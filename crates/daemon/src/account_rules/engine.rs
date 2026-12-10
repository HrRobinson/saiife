//! The account rules pipeline (R3), pure: no files, no clock, no network.
//!
//! [`step`] takes one statement as the hub delivered it (§2.2: statement
//! bytes, bundle bytes or null, the hub's content refusal or null) and
//! decides, in this order:
//!
//! 1. parse the `SignedStatement` strictly: its bytes must be exactly what
//!    `serde_json::to_vec` writes for it (contract §2.3), else
//!    `bad_signature`;
//! 2. `Chain::tick`, then `Chain::apply`: any refusal leaves the head where it
//!    is (AR-2) and maps to an ack reason ([`reason_for`]);
//! 3. once the head advanced (R-R6): a hub-refused statement is
//!    `hub_refused`; a statement that keeps the target's policy repeats the
//!    current state; else the bundle must hash to `policy_sha256`
//!    (`bundle_hash`), be canonical and valid (`bundle_invalid`) and not need
//!    a newer saiife (`too_old`, AR-10);
//! 4. classify it against the applied bundle on the local config (AR-5),
//!    keep loosening items back unless the `loosen` mode lets them through
//!    (AR-6), and compile the candidate (`compile_failed`).
//!
//! Refused content never changes the applied rules nor the target; applied
//! rules never expire (R-R8).

use saiife_org::verify::{MAX_SKEW, MAX_VALIDITY, RP_APP, RP_CLI};
use saiife_org::{Applied, Chain, OrgError, OrgSig, OrgState, SignedStatement, Statement};
use saiife_policy::account::{
    bundle_sha256, canonical_bytes, classify, parse_canonical, partial, too_new, Bundle, Item,
};
use saiife_policy::{Loosen, SystemConfig};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// The largest statement the hub serves (contract §2.3).
pub const MAX_STATEMENT_BYTES: usize = 131_072;
/// The most pending loosening items an ack reports (contract §2.4).
pub const MAX_PENDING_LOOSEN: usize = 10_000;

/// What the machine did with a statement (the ack's `outcome`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Applied,
    Partial,
    Rejected,
    TooOld,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Applied => "applied",
            Outcome::Partial => "partial",
            Outcome::Rejected => "rejected",
            Outcome::TooOld => "too_old",
        }
    }
}

/// The engine's state. The caller loads it from the store, runs [`step`] on
/// each statement and persists every part of it afterwards: `chain` always
/// (a `tick` may have activated a recovery even when the statement was
/// refused) and `target` always (a refused policy change supersedes it),
/// `applied`/`applied_seq` when [`Step::write`] is set (and only once
/// `current.json` is written and the reload succeeded).
#[derive(Debug, Clone)]
pub struct Input {
    pub chain: Chain,
    /// The bundle in `current.json` (empty when none).
    pub applied: Bundle,
    /// The seq of the statement whose target `applied` was built from.
    pub applied_seq: u64,
    /// The latest verified, not refused policy and its seq (`None`: none
    /// yet; a null `policy_sha256` is `Bundle::empty()`). After a statement
    /// that changed the policy but was refused, the applied bundle at that
    /// statement's seq (the old target is superseded). Persist it after
    /// every step.
    pub target: Option<(u64, Bundle)>,
    pub loosen: Loosen,
    /// The local config WITHOUT the account layer (loaded with
    /// `AccountSrc::Off`): a merged config already holds the account's packs
    /// and shorter timeouts and would hide loosening items.
    pub local: SystemConfig,
    /// Built-in default-on pack ids (plus `core.lock` on a locked host).
    pub default_on: BTreeSet<String>,
    /// A local `accept` grant: the target seq and the sorted hashes of the
    /// loosening items it accepts (AR-6).
    pub accepted: Option<(u64, Vec<String>)>,
}

/// What one statement did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// The head moved to this statement.
    pub advanced: bool,
    pub outcome: Outcome,
    /// Set iff `outcome` is `Rejected` or `TooOld`; one of RULES_REASONS.
    pub reason: Option<&'static str>,
    /// The loosening items of the target not applied.
    pub pending: Vec<Item>,
    /// The new applied bundle and its seq: write `current.json`.
    pub write: Option<(u64, Bundle)>,
    /// (tighten, loosen) items between the applied bundle and the target.
    pub changes: (usize, usize),
}

impl Step {
    /// The ack's `pending_loosen`: the pending count, capped.
    pub fn pending_loosen(&self) -> u32 {
        u32::try_from(self.pending.len().min(MAX_PENDING_LOOSEN)).unwrap_or(0)
    }
}

fn reject(advanced: bool, reason: &'static str) -> Step {
    Step {
        advanced,
        outcome: Outcome::Rejected,
        reason: Some(reason),
        pending: Vec::new(),
        write: None,
        changes: (0, 0),
    }
}

/// `bytes` as a `SignedStatement`, only when they are its `serde_json`
/// normal form (anything else would hash differently on the hub).
pub fn parse_strict(bytes: &[u8]) -> Option<SignedStatement> {
    if bytes.len() > MAX_STATEMENT_BYTES {
        return None;
    }
    let s: SignedStatement = serde_json::from_slice(bytes).ok()?;
    (serde_json::to_vec(&s).ok()? == bytes).then_some(s)
}

/// The window rules of `saiife_org::verify` (`check_window`): false when
/// one of them fails.
fn window_ok(st: &Statement, now: u64) -> bool {
    let Some(span) = st.valid_until.checked_sub(st.issued_at) else {
        return false;
    };
    span <= MAX_VALIDITY
        && st.valid_from <= st.valid_until
        && st.issued_at <= now.saturating_add(MAX_SKEW)
        && st.valid_until <= now.saturating_add(MAX_VALIDITY)
}

/// The ack reason for a `Chain::apply` refusal of `st` against `head`.
pub fn reason_for(e: OrgError, head: &Statement, st: &Statement, now: u64) -> &'static str {
    match e {
        OrgError::Chain if st.org != head.org => "chain_mismatch",
        OrgError::Chain if head.seq.checked_add(1) != Some(st.seq) => "bad_seq",
        OrgError::Chain => "bad_prev",
        OrgError::Threshold => "threshold",
        OrgError::WebGrant => "web_loosening",
        OrgError::HubRp | OrgError::Touch(_) | OrgError::Kind => "bad_signature",
        OrgError::Expired | OrgError::NotYetValid => "bad_window",
        OrgError::Malformed if !window_ok(st, now) => "bad_window",
        OrgError::Malformed => "bad_signature",
        // Only `Head::pin` returns it, never `Chain::apply`: a local
        // refusal that is never acked. Here anyway: a refusal.
        OrgError::PinMismatch => "internal",
    }
}

/// Whether `s` carries a touch whose credential, in `roster`, is an app or
/// CLI one (the verified touch `loosen = "signed"` needs, AR-6). Only
/// meaningful once `Chain::apply` verified every signature of `s`.
pub fn has_app_cli_touch(roster: &OrgState, s: &SignedStatement) -> bool {
    s.sigs.iter().any(|sig| match sig {
        OrgSig::Touch { member, assertion } => roster
            .members
            .iter()
            .filter(|m| &m.id == member)
            .flat_map(|m| m.credentials.iter())
            .any(|c| c.id == assertion.credential_id() && (c.rp_id == RP_APP || c.rp_id == RP_CLI)),
        OrgSig::Recovery { .. } => false,
    })
}

fn target_of(inp: &Input) -> (u64, Bundle) {
    inp.target
        .clone()
        .unwrap_or_else(|| (inp.applied_seq, inp.applied.clone()))
}

/// The statement's `policy_sha256` names the same rules as `target`.
fn same_policy(policy: Option<&str>, target: &Bundle) -> bool {
    match policy {
        None => *target == Bundle::empty(),
        Some(h) => h == bundle_sha256(&canonical_bytes(target)),
    }
}

/// The current state, unchanged: applied, or partial with the target's
/// loosening items still pending.
pub fn current(inp: &Input, advanced: bool) -> Step {
    let (_, target) = target_of(inp);
    let pending = classify(&inp.local, &inp.default_on, &inp.applied, &target).loosen;
    Step {
        advanced,
        outcome: if pending.is_empty() {
            Outcome::Applied
        } else {
            Outcome::Partial
        },
        reason: None,
        pending,
        write: None,
        changes: (0, 0),
    }
}

/// Runs one statement through the pipeline (module doc). `compile` checks a
/// candidate bundle at a seq the way a reload would (Task 7: the real load
/// and guard compile with `AccountSrc::Given`).
pub fn step(
    inp: &mut Input,
    stmt: &[u8],
    bundle: Option<&[u8]>,
    refused: Option<&str>,
    now: u64,
    version: &str,
    compile: &dyn Fn(&Bundle, u64) -> Result<(), String>,
) -> Step {
    let Some(s) = parse_strict(stmt) else {
        return reject(false, "bad_signature");
    };
    inp.chain.tick(now);
    let prev = inp.chain.head.statement.clone();
    let st = s.statement.clone();
    let touch = has_app_cli_touch(&prev.state, &s);
    match inp.chain.apply(s, now) {
        Err(e) => return reject(false, reason_for(e, &prev, &st, now)),
        // Verified, waiting out its delay: nothing moved yet.
        Ok(Applied::PendingRecovery) => return current(inp, false),
        Ok(Applied::Advanced | Applied::RecoveryCancelled | Applied::RecoveryActivated) => {}
    }
    let policy = st.state.policy_sha256.as_deref();
    let changed = !same_policy(policy, &target_of(inp).1);
    if refused.is_some() {
        if changed {
            supersede(inp, st.seq);
        }
        return reject(true, "hub_refused");
    }
    if !changed {
        return current(inp, true);
    }
    let target = match policy {
        None => Bundle::empty(),
        Some(h) => {
            let Some(bytes) = bundle.filter(|b| bundle_sha256(b) == h) else {
                supersede(inp, st.seq);
                return reject(true, "bundle_hash");
            };
            match parse_canonical(bytes) {
                Ok(b) => b,
                Err(_) => {
                    supersede(inp, st.seq);
                    return reject(true, "bundle_invalid");
                }
            }
        }
    };
    let out = adopt(inp, st.seq, target, touch, true, version, compile);
    if out.write.is_none() {
        supersede(inp, st.seq);
    }
    out
}

/// A newer statement changed the policy but its content was refused: the
/// old target is superseded (AR-6, fail closed). The applied rules stay as
/// they are and become the target at `seq`, so nothing of the old target is
/// pending or acceptable any more (an old accept grant no longer matches).
fn supersede(inp: &mut Input, seq: u64) {
    inp.target = Some((seq, inp.applied.clone()));
}

/// Re-runs the current target (after a local `accept`, or at `enable` with a
/// freshly set target): `touch` says whether the statement that set it
/// carries a verified app/CLI touch.
pub fn reapply(
    inp: &mut Input,
    touch: bool,
    version: &str,
    compile: &dyn Fn(&Bundle, u64) -> Result<(), String>,
) -> Step {
    let (seq, target) = target_of(inp);
    let c = classify(&inp.local, &inp.default_on, &inp.applied, &target);
    if c.tighten.is_empty() && c.loosen.is_empty() {
        // Nothing to apply (a superseded target among others): no write.
        return current(inp, false);
    }
    adopt(inp, seq, target, touch, false, version, compile)
}

fn sorted_hashes(items: &[Item]) -> Vec<String> {
    let mut h: Vec<String> = items.iter().map(Item::hash).collect();
    h.sort();
    h
}

/// Classify, hold back, compile, and on success make `target` (at `seq`) the
/// target and the candidate the applied bundle.
fn adopt(
    inp: &mut Input,
    seq: u64,
    target: Bundle,
    touch: bool,
    advanced: bool,
    version: &str,
    compile: &dyn Fn(&Bundle, u64) -> Result<(), String>,
) -> Step {
    if too_new(&target, version) {
        return Step {
            advanced,
            outcome: Outcome::TooOld,
            reason: Some("min_saiife"),
            pending: Vec::new(),
            write: None,
            changes: (0, 0),
        };
    }
    let c = classify(&inp.local, &inp.default_on, &inp.applied, &target);
    let accepted = inp.accepted.as_ref().is_some_and(|(s, hashes)| {
        let mut hashes = hashes.clone();
        hashes.sort();
        *s == seq && hashes == sorted_hashes(&c.loosen)
    });
    let let_through = match inp.loosen {
        Loosen::Signed => touch || accepted,
        Loosen::Local => accepted,
        Loosen::Never => false,
    };
    let pending = if let_through {
        Vec::new()
    } else {
        c.loosen.clone()
    };
    let candidate = partial(&inp.applied, &target, &pending);
    // Held-back items plus the target can break the bundle limits; the
    // loader would then refuse `current.json`.
    if parse_canonical(&canonical_bytes(&candidate)).is_err() || compile(&candidate, seq).is_err() {
        return reject(advanced, "compile_failed");
    }
    inp.applied = candidate.clone();
    inp.applied_seq = seq;
    inp.target = Some((seq, target));
    Step {
        advanced,
        outcome: if pending.is_empty() {
            Outcome::Applied
        } else {
            Outcome::Partial
        },
        reason: None,
        pending,
        write: Some((seq, candidate)),
        changes: (c.tighten.len(), c.loosen.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use saiife_org::personal::{genesis, next_policy};
    use saiife_org::verify::{verify_genesis, Head, RP_WEB};
    use saiife_org::Kind;
    use saiife_policy::account::ItemKind;
    use saiife_touch::soft::SoftAuthenticator;

    const NOW: u64 = 1_800_000_000;
    const ORG: &str = "acct_0123456789abcdef0123456789abcdef";
    const VERSION: &str = "1.0.0";
    const ORIGIN: &str = "https://workspace.saiife.com";

    fn rpub() -> String {
        let mut b = vec![7u8; 65];
        b[0] = 0x04;
        URL_SAFE_NO_PAD.encode(b)
    }

    fn sign(st: Statement, soft: &SoftAuthenticator) -> Vec<u8> {
        let ch = st.challenge().unwrap();
        serde_json::to_vec(&SignedStatement {
            statement: st,
            sigs: vec![OrgSig::Touch {
                member: "owner".into(),
                assertion: soft.assert_ctap(RP_CLI, &ch),
            }],
        })
        .unwrap()
    }

    fn local() -> SystemConfig {
        toml::from_str("version = 2\n").unwrap()
    }

    fn input(head: Head, loosen: Loosen) -> Input {
        Input {
            chain: Chain::new(head),
            applied: Bundle::empty(),
            applied_seq: 0,
            target: None,
            loosen,
            local: local(),
            default_on: BTreeSet::new(),
            accepted: None,
        }
    }

    /// A pinned personal chain at its genesis, signed by one CLI key.
    fn setup(loosen: Loosen) -> (SoftAuthenticator, Input) {
        let soft = SoftAuthenticator::new_es256();
        let g = genesis(ORG, soft.credential(RP_CLI, 0, "k"), rpub(), NOW);
        let signed: SignedStatement = serde_json::from_slice(&sign(g, &soft)).unwrap();
        let head = verify_genesis(&signed, NOW).unwrap();
        (soft, input(head, loosen))
    }

    fn bundle(packs: &[&str], ask: &[&str]) -> Bundle {
        let mut b = Bundle::empty();
        b.packs = packs.iter().map(|s| s.to_string()).collect();
        b.ask = ask.iter().map(|s| s.to_string()).collect();
        b
    }

    /// Packs on only: every item tightens.
    fn tight() -> Bundle {
        bundle(&["core.git"], &[])
    }

    /// A pack on (tighten) and an ask entry (always loosen).
    fn loose() -> Bundle {
        bundle(&["core.git"], &["core.git/force-push"])
    }

    /// The next policy statement after the held head, signed, with its
    /// bundle bytes.
    fn policy(inp: &Input, soft: &SoftAuthenticator, b: Option<&Bundle>, at: u64) -> Stmt {
        let bytes = b.map(canonical_bytes);
        let st = next_policy(
            &inp.chain.head.statement,
            bytes.as_deref().map(bundle_sha256),
            at,
        );
        Stmt {
            stmt: sign(st, soft),
            bundle: bytes,
        }
    }

    struct Stmt {
        stmt: Vec<u8>,
        bundle: Option<Vec<u8>>,
    }

    fn ok(_: &Bundle, _: u64) -> Result<(), String> {
        Ok(())
    }

    fn run(inp: &mut Input, s: &Stmt, refused: Option<&str>, now: u64) -> Step {
        step(
            inp,
            &s.stmt,
            s.bundle.as_deref(),
            refused,
            now,
            VERSION,
            &ok,
        )
    }

    fn head_seq(inp: &Input) -> u64 {
        inp.chain.head.statement.seq
    }

    fn ask_item() -> Item {
        Item {
            kind: ItemKind::AskAdd,
            key: "core.git/force-push".into(),
        }
    }

    fn assert_rejected(s: &Step, advanced: bool, reason: &str) {
        assert_eq!(s.outcome, Outcome::Rejected);
        assert_eq!(s.reason, Some(reason));
        assert_eq!(s.advanced, advanced);
        assert_eq!(s.write, None);
        assert!(s.pending.is_empty());
        assert_eq!(s.pending_loosen(), 0);
    }

    #[test]
    fn genesis_then_policy_applies() {
        let (soft, mut inp) = setup(Loosen::Signed);
        let p = policy(&inp, &soft, Some(&tight()), NOW + 10);
        let s = run(&mut inp, &p, None, NOW + 20);
        assert!(s.advanced);
        assert_eq!((s.outcome, s.reason), (Outcome::Applied, None));
        assert_eq!(s.write, Some((1, tight())));
        assert_eq!(s.changes, (1, 0));
        assert_eq!(head_seq(&inp), 1);
        assert_eq!(inp.applied, tight());
        assert_eq!(inp.target, Some((1, tight())));
    }

    #[test]
    fn tighten_applies_under_local() {
        let (soft, mut inp) = setup(Loosen::Local);
        let p = policy(&inp, &soft, Some(&tight()), NOW + 10);
        let s = run(&mut inp, &p, None, NOW + 20);
        assert_eq!(s.outcome, Outcome::Applied);
        assert_eq!(s.write, Some((1, tight())));
    }

    #[test]
    fn loosen_pending_under_local() {
        let (soft, mut inp) = setup(Loosen::Local);
        let p = policy(&inp, &soft, Some(&loose()), NOW + 10);
        let s = run(&mut inp, &p, None, NOW + 20);
        assert!(s.advanced);
        assert_eq!((s.outcome, s.reason), (Outcome::Partial, None));
        assert_eq!(s.pending, vec![ask_item()]);
        assert_eq!(s.pending_loosen(), 1);
        assert_eq!(s.changes, (1, 1));
        // The tighten item applies, the ask entry waits.
        assert_eq!(s.write, Some((1, tight())));
        assert_eq!(inp.target, Some((1, loose())));
    }

    #[test]
    fn loosen_applied_under_signed() {
        let (soft, mut inp) = setup(Loosen::Signed);
        let p = policy(&inp, &soft, Some(&loose()), NOW + 10);
        let s = run(&mut inp, &p, None, NOW + 20);
        assert_eq!(s.outcome, Outcome::Applied);
        assert!(s.pending.is_empty());
        assert_eq!(s.changes, (1, 1));
        assert_eq!(s.write, Some((1, loose())));
    }

    #[test]
    fn loosen_pending_under_never_even_with_grant() {
        let (soft, mut inp) = setup(Loosen::Never);
        let p = policy(&inp, &soft, Some(&loose()), NOW + 10);
        let s = run(&mut inp, &p, None, NOW + 20);
        assert_eq!(s.outcome, Outcome::Partial);
        assert_eq!(s.pending, vec![ask_item()]);
        inp.accepted = Some((1, vec![ask_item().hash()]));
        let s = reapply(&mut inp, true, VERSION, &ok);
        assert_eq!(s.outcome, Outcome::Partial);
        assert_eq!(inp.applied, tight());
    }

    #[test]
    fn accept_grant_applies_pending() {
        let (soft, mut inp) = setup(Loosen::Local);
        let p = policy(&inp, &soft, Some(&loose()), NOW + 10);
        let s = run(&mut inp, &p, None, NOW + 20);
        assert_eq!(s.outcome, Outcome::Partial);
        inp.accepted = Some((1, vec![ask_item().hash()]));
        let s = reapply(&mut inp, false, VERSION, &ok);
        assert!(!s.advanced);
        assert_eq!((s.outcome, s.reason), (Outcome::Applied, None));
        assert_eq!(s.write, Some((1, loose())));
        assert_eq!(inp.applied, loose());
    }

    #[test]
    fn grant_for_older_seq_ignored() {
        let (soft, mut inp) = setup(Loosen::Local);
        let p = policy(&inp, &soft, Some(&loose()), NOW + 10);
        assert_eq!(run(&mut inp, &p, None, NOW + 20).outcome, Outcome::Partial);
        // Granted for seq 1; seq 2 holds the same loosening item.
        inp.accepted = Some((1, vec![ask_item().hash()]));
        let b2 = bundle(&["cloud.aws", "core.git"], &["core.git/force-push"]);
        let p2 = policy(&inp, &soft, Some(&b2), NOW + 30);
        let s = run(&mut inp, &p2, None, NOW + 40);
        assert_eq!(s.outcome, Outcome::Partial);
        assert_eq!(s.pending, vec![ask_item()]);
        assert_eq!(s.write, Some((2, bundle(&["cloud.aws", "core.git"], &[]))));
        let s = reapply(&mut inp, false, VERSION, &ok);
        assert_eq!(s.outcome, Outcome::Partial);
        assert!(!inp.applied.ask.contains("core.git/force-push"));
    }

    #[test]
    fn replayed_old_seq_is_bad_seq() {
        let (soft, mut inp) = setup(Loosen::Signed);
        let p = policy(&inp, &soft, Some(&tight()), NOW + 10);
        assert_eq!(run(&mut inp, &p, None, NOW + 20).outcome, Outcome::Applied);
        let before = (inp.chain.clone(), inp.applied.clone(), inp.target.clone());
        let s = run(&mut inp, &p, None, NOW + 30);
        assert_rejected(&s, false, "bad_seq");
        assert_eq!(
            (inp.chain.clone(), inp.applied.clone(), inp.target.clone()),
            before
        );
    }

    #[test]
    fn wrong_prev_is_bad_prev() {
        let (soft, mut inp) = setup(Loosen::Signed);
        let mut st = next_policy(&inp.chain.head.statement, None, NOW + 10);
        st.prev = format!("sha256:{}", "00".repeat(32));
        let p = Stmt {
            stmt: sign(st, &soft),
            bundle: None,
        };
        assert_rejected(&run(&mut inp, &p, None, NOW + 20), false, "bad_prev");
        assert_eq!(head_seq(&inp), 0);
    }

    #[test]
    fn other_chain_org_is_chain_mismatch() {
        let (soft, mut inp) = setup(Loosen::Signed);
        let bytes = canonical_bytes(&tight());
        let mut st = next_policy(
            &inp.chain.head.statement,
            Some(bundle_sha256(&bytes)),
            NOW + 10,
        );
        st.org = "acct_ffffffffffffffffffffffffffffffff".into();
        let p = Stmt {
            stmt: sign(st, &soft),
            bundle: Some(bytes),
        };
        assert_rejected(&run(&mut inp, &p, None, NOW + 20), false, "chain_mismatch");
        assert_eq!(head_seq(&inp), 0);
        assert_eq!(inp.applied, Bundle::empty());
    }

    #[test]
    fn swapped_bundle_is_bundle_hash() {
        let (soft, mut inp) = setup(Loosen::Signed);
        let mut p = policy(&inp, &soft, Some(&tight()), NOW + 10);
        p.bundle = Some(canonical_bytes(&loose()));
        let s = run(&mut inp, &p, None, NOW + 20);
        assert_rejected(&s, true, "bundle_hash");
        assert_eq!(head_seq(&inp), 1);
        assert_eq!(inp.applied, Bundle::empty());
        // Superseded: the applied rules are the target at the refusing seq.
        assert_eq!(inp.target, Some((1, Bundle::empty())));
        // No bundle at all is the same refusal.
        let mut p = policy(&inp, &soft, Some(&loose()), NOW + 30);
        p.bundle = None;
        assert_rejected(&run(&mut inp, &p, None, NOW + 40), true, "bundle_hash");
    }

    #[test]
    fn hub_refused_advances_but_never_applies() {
        let (soft, mut inp) = setup(Loosen::Signed);
        let p = policy(&inp, &soft, Some(&loose()), NOW + 10);
        let s = run(&mut inp, &p, Some("pro_required"), NOW + 20);
        assert_rejected(&s, true, "hub_refused");
        assert_eq!(head_seq(&inp), 1);
        assert_eq!(inp.applied, Bundle::empty());
        // Superseded: the applied rules are the target at the refusing seq.
        assert_eq!(inp.target, Some((1, Bundle::empty())));
        let p2 = policy(&inp, &soft, Some(&tight()), NOW + 30);
        let s = run(&mut inp, &p2, None, NOW + 40);
        assert_eq!(s.outcome, Outcome::Applied);
        assert_eq!(s.write, Some((2, tight())));
    }

    #[test]
    fn invalid_bundle_bytes_are_bundle_invalid() {
        let (soft, mut inp) = setup(Loosen::Signed);
        // Valid JSON, hashing to policy_sha256, but not a canonical bundle.
        let bytes = br#"{"version":1}"#.to_vec();
        let st = next_policy(
            &inp.chain.head.statement,
            Some(bundle_sha256(&bytes)),
            NOW + 10,
        );
        let p = Stmt {
            stmt: sign(st, &soft),
            bundle: Some(bytes),
        };
        assert_rejected(&run(&mut inp, &p, None, NOW + 20), true, "bundle_invalid");
        assert_eq!(head_seq(&inp), 1);
        assert_eq!(inp.applied, Bundle::empty());
    }

    #[test]
    fn compile_error_is_compile_failed() {
        let (soft, mut inp) = setup(Loosen::Signed);
        let p = policy(&inp, &soft, Some(&tight()), NOW + 10);
        let seen = std::cell::Cell::new(None);
        let fail = |b: &Bundle, seq: u64| -> Result<(), String> {
            seen.set(Some((b.clone(), seq)));
            Err("bad regex".into())
        };
        let s = step(
            &mut inp,
            &p.stmt,
            p.bundle.as_deref(),
            None,
            NOW + 20,
            VERSION,
            &fail,
        );
        assert_rejected(&s, true, "compile_failed");
        assert_eq!(seen.take(), Some((tight(), 1)));
        assert_eq!(head_seq(&inp), 1);
        assert_eq!(inp.applied, Bundle::empty());
        // Superseded: the applied rules are the target at the refusing seq.
        assert_eq!(inp.target, Some((1, Bundle::empty())));
    }

    #[test]
    fn too_new_bundle_is_too_old() {
        let (soft, mut inp) = setup(Loosen::Signed);
        let mut b = tight();
        b.min_saiife = "9999.0.0".into();
        let p = policy(&inp, &soft, Some(&b), NOW + 10);
        let s = run(&mut inp, &p, None, NOW + 20);
        assert!(s.advanced);
        assert_eq!((s.outcome, s.reason), (Outcome::TooOld, Some("min_saiife")));
        assert_eq!(s.write, None);
        assert_eq!(inp.applied, Bundle::empty());
        // Superseded: the applied rules are the target at the refusing seq.
        assert_eq!(inp.target, Some((1, Bundle::empty())));
    }

    #[test]
    fn expired_or_out_of_window_is_bad_window() {
        let (soft, mut inp) = setup(Loosen::Signed);
        let p = policy(&inp, &soft, Some(&tight()), NOW + 10);
        let late = NOW + 10 + MAX_VALIDITY + 1;
        assert_rejected(&run(&mut inp, &p, None, late), false, "bad_window");
        assert_eq!(head_seq(&inp), 0);
        // Issued too far in the future (a window `Malformed`).
        let p = policy(&inp, &soft, Some(&tight()), NOW + 10_000);
        assert_rejected(&run(&mut inp, &p, None, NOW + 20), false, "bad_window");
        assert_eq!(head_seq(&inp), 0);
        assert_eq!(inp.applied, Bundle::empty());
    }

    #[test]
    fn web_only_signature_is_web_loosening() {
        let cli = SoftAuthenticator::new_es256();
        let web = SoftAuthenticator::new_es256();
        let mut g = genesis(ORG, cli.credential(RP_CLI, 0, "k"), rpub(), NOW);
        g.state.members[0]
            .credentials
            .push(web.web_credential(RP_WEB, ORIGIN, 0));
        let signed: SignedStatement = serde_json::from_slice(&sign(g, &cli)).unwrap();
        let mut inp = input(verify_genesis(&signed, NOW).unwrap(), Loosen::Signed);
        let bytes = canonical_bytes(&tight());
        let st = next_policy(
            &inp.chain.head.statement,
            Some(bundle_sha256(&bytes)),
            NOW + 10,
        );
        let ch = st.challenge().unwrap();
        let stmt = serde_json::to_vec(&SignedStatement {
            statement: st,
            sigs: vec![OrgSig::Touch {
                member: "owner".into(),
                assertion: web.assert_webauthn(RP_WEB, ORIGIN, &ch),
            }],
        })
        .unwrap();
        let p = Stmt {
            stmt,
            bundle: Some(bytes),
        };
        assert_rejected(&run(&mut inp, &p, None, NOW + 20), false, "web_loosening");
        assert_eq!(head_seq(&inp), 0);
        assert_eq!(inp.applied, Bundle::empty());
    }

    #[test]
    fn foreign_key_is_bad_signature() {
        let (_soft, mut inp) = setup(Loosen::Signed);
        let other = SoftAuthenticator::new_es256();
        let p = policy(&inp, &other, Some(&tight()), NOW + 10);
        assert_rejected(&run(&mut inp, &p, None, NOW + 20), false, "bad_signature");
        assert_eq!(head_seq(&inp), 0);
    }

    #[test]
    fn unparsable_or_non_normal_bytes_are_bad_signature() {
        let (soft, mut inp) = setup(Loosen::Signed);
        let p = policy(&inp, &soft, Some(&tight()), NOW + 10);
        let garbage = Stmt {
            stmt: b"not json".to_vec(),
            bundle: p.bundle.clone(),
        };
        assert_rejected(
            &run(&mut inp, &garbage, None, NOW + 20),
            false,
            "bad_signature",
        );
        // Same statement, re-serialised with whitespace: not the normal form.
        let v: serde_json::Value = serde_json::from_slice(&p.stmt).unwrap();
        let pretty = Stmt {
            stmt: serde_json::to_vec_pretty(&v).unwrap(),
            bundle: p.bundle.clone(),
        };
        assert_rejected(
            &run(&mut inp, &pretty, None, NOW + 20),
            false,
            "bad_signature",
        );
        assert_eq!(head_seq(&inp), 0);
        // The normal form itself is accepted.
        assert_eq!(run(&mut inp, &p, None, NOW + 20).outcome, Outcome::Applied);
    }

    #[test]
    fn roster_only_statement_after_partial_repeats_partial() {
        let (soft, mut inp) = setup(Loosen::Local);
        let p = policy(&inp, &soft, Some(&loose()), NOW + 10);
        assert_eq!(run(&mut inp, &p, None, NOW + 20).outcome, Outcome::Partial);
        let head = &inp.chain.head.statement;
        let mut st = next_policy(head, head.state.policy_sha256.clone(), NOW + 30);
        st.kind = Kind::Roster;
        let r = Stmt {
            stmt: sign(st, &soft),
            bundle: None,
        };
        let s = run(&mut inp, &r, None, NOW + 40);
        assert!(s.advanced);
        assert_eq!((s.outcome, s.reason), (Outcome::Partial, None));
        assert_eq!(s.pending, vec![ask_item()]);
        assert_eq!(s.write, None);
        assert_eq!(head_seq(&inp), 2);
        assert_eq!(inp.target, Some((1, loose())));
    }

    #[test]
    fn null_policy_after_rules_is_all_loosen() {
        let (soft, mut inp) = setup(Loosen::Local);
        let p = policy(&inp, &soft, Some(&tight()), NOW + 10);
        assert_eq!(run(&mut inp, &p, None, NOW + 20).outcome, Outcome::Applied);
        let p2 = policy(&inp, &soft, None, NOW + 30);
        assert_eq!(p2.bundle, None);
        let s = run(&mut inp, &p2, None, NOW + 40);
        assert!(s.advanced);
        assert_eq!(s.outcome, Outcome::Partial);
        assert_eq!(s.changes, (0, 1));
        assert_eq!(
            s.pending,
            vec![Item {
                kind: ItemKind::PackOff,
                key: "core.git".into()
            }]
        );
        // The pack stays on until accepted.
        assert_eq!(s.write, Some((2, tight())));
        assert_eq!(inp.target, Some((2, Bundle::empty())));
    }

    #[test]
    fn refused_newer_policy_kills_old_grant() {
        // Every content refusal of a changed policy supersedes T1.
        type Spoil = fn(&mut Stmt) -> Option<&'static str>;
        let cases: [(&str, Spoil); 4] = [
            ("hub_refused", |_| Some("pro_required")),
            ("bundle_hash", |p| {
                p.bundle = Some(canonical_bytes(&tight()));
                None
            }),
            ("compile_failed", |_| None),
            ("min_saiife", |_| None),
        ];
        for (reason, spoil) in cases {
            let (soft, mut inp) = setup(Loosen::Local);
            let p = policy(&inp, &soft, Some(&loose()), NOW + 10);
            assert_eq!(run(&mut inp, &p, None, NOW + 20).outcome, Outcome::Partial);
            let mut t2 = bundle(&["cloud.aws"], &[]);
            if reason == "min_saiife" {
                t2.min_saiife = "9999.0.0".into();
            }
            let mut p2 = policy(&inp, &soft, Some(&t2), NOW + 30);
            let refused = spoil(&mut p2);
            let fail = |_: &Bundle, _: u64| -> Result<(), String> { Err("no".into()) };
            let compile: &dyn Fn(&Bundle, u64) -> Result<(), String> = if reason == "compile_failed"
            {
                &fail
            } else {
                &ok
            };
            let s = step(
                &mut inp,
                &p2.stmt,
                p2.bundle.as_deref(),
                refused,
                NOW + 40,
                VERSION,
                compile,
            );
            assert_eq!(s.reason, Some(reason));
            assert!(s.advanced);
            assert_eq!(inp.applied, tight(), "{reason}");
            // T1's grant applies nothing now.
            inp.accepted = Some((1, vec![ask_item().hash()]));
            let s = reapply(&mut inp, false, VERSION, &ok);
            assert_eq!(s.write, None, "{reason}");
            assert!(s.pending.is_empty(), "{reason}");
            assert_eq!(inp.applied, tight(), "{reason}");
            assert!(current(&inp, false).pending.is_empty(), "{reason}");
        }
    }

    #[test]
    fn hub_refused_unchanged_policy_keeps_grant() {
        let (soft, mut inp) = setup(Loosen::Local);
        let p = policy(&inp, &soft, Some(&loose()), NOW + 10);
        assert_eq!(run(&mut inp, &p, None, NOW + 20).outcome, Outcome::Partial);
        let head = &inp.chain.head.statement;
        let mut st = next_policy(head, head.state.policy_sha256.clone(), NOW + 30);
        st.kind = Kind::Roster;
        let r = Stmt {
            stmt: sign(st, &soft),
            bundle: None,
        };
        assert_rejected(
            &run(&mut inp, &r, Some("pro_required"), NOW + 40),
            true,
            "hub_refused",
        );
        inp.accepted = Some((1, vec![ask_item().hash()]));
        let s = reapply(&mut inp, false, VERSION, &ok);
        assert_eq!(s.outcome, Outcome::Applied);
        assert_eq!(inp.applied, loose());
    }

    #[test]
    fn candidate_over_limits_is_compile_failed() {
        let (soft, mut inp) = setup(Loosen::Local);
        let names = |p: &str| (0..64).map(|i| format!("core.{p}{i}")).collect::<Vec<_>>();
        let (a, b) = (names("a"), names("b"));
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        let b: Vec<&str> = b.iter().map(String::as_str).collect();
        inp.applied = bundle(&a, &[]);
        inp.target = Some((0, inp.applied.clone()));
        // 64 new packs on, 64 old packs off held back: 128 packs.
        let p = policy(&inp, &soft, Some(&bundle(&b, &[])), NOW + 10);
        let called = std::cell::Cell::new(false);
        let compile = |_: &Bundle, _: u64| -> Result<(), String> {
            called.set(true);
            Ok(())
        };
        let s = step(
            &mut inp,
            &p.stmt,
            p.bundle.as_deref(),
            None,
            NOW + 20,
            VERSION,
            &compile,
        );
        assert_rejected(&s, true, "compile_failed");
        assert!(!called.get());
        assert_eq!(inp.applied, bundle(&a, &[]));
    }

    #[test]
    fn pending_count_is_capped() {
        let s = Step {
            advanced: true,
            outcome: Outcome::Partial,
            reason: None,
            pending: vec![ask_item(); MAX_PENDING_LOOSEN + 5],
            write: None,
            changes: (0, 0),
        };
        assert_eq!(s.pending_loosen(), 10_000);
    }
}
