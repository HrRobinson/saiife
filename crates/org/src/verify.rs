//! Verify org heads: the genesis statement and each next statement (spec 6.1,
//! 6.3, 6.5, 8.2). Pure: the caller stores the returned head.
//!
//! `verify_next` checks, stopping at the first failure:
//! 0. shape: `Statement::check` and `OrgState::validate` on the incoming
//!    state (`Malformed`), so untrusted input never reaches `preimage`;
//! 1. chain: same org, `seq` = head + 1, `prev` = head hash (`Chain`); then
//!    the validity window, also bounded against `now` (`Malformed`);
//! 2. the diff fits the kind (`Kind`);
//! 3. every signature: the signer and credential are looked up in the
//!    **head** state, so a key added by this statement can't sign it; rp id
//!    `saiife.com` is always refused (`HubRp`; `OrgState::validate` already
//!    keeps it out of every head, so this is defence in depth),
//!    `workspace.saiife.com` only
//!    signs a `roster` statement that grants nothing (`WebGrant`; spec 6.5:
//!    any root, policy or audit_key statement is app or CLI only), then the
//!    touch itself with UV (`Touch`); a credential that is not
//!    `uv_credible` (every app key, as a roster carries no evidence) is
//!    refused `Touch(NotVerified)` before the touch is checked;
//! 4. distinct signers by role reach what the diff needs (`Threshold`);
//! 5. freshness (`Expired`).
//!
//! A recovery signature never advances the head through `verify_next`
//! (`Threshold`): `verify_recovery` checks the break-glass path (spec 6.4)
//! and `recovery::Chain` holds it for `RECOVERY_DELAY`. Daemons must go
//! through `Chain::apply` and `Chain::tick`, never call `verify_next`
//! directly while a recovery may be pending (only an owner cancel may move
//! the head then), and must persist the whole `Chain` (`head` and
//! `pending`) atomically; `Chain` and `Head` are serde types for that.
//!
//! Self-removal: `Diff::self_removal_of` is set both when a member leaves and
//! when a member only trims their own credentials or device keys. Either way
//! that member's own signature is enough (spec 6.3), even for an admin or
//! owner, as long as the statement keeps the head's `valid_from` and
//! `valid_until` (a member must not shorten the roster's life and stall org
//! approvals). `OrgState::validate` keeps enough grant-capable owners. A
//! member whose only credentials are app keys cannot self-remove until
//! attestation evidence (TR2a) lets app keys sign; an admin removes them.
//!
//! `verify_genesis`, `verify_next` and `verify_cancel` first refuse more than
//! `MAX_SIGS` signatures (`Malformed`); `verify_recovery` takes exactly one
//! recovery signature and refuses anything else before any crypto
//! (`Threshold`).
//! A daemon that loads a persisted `Chain` or `Head` from disk calls
//! `Chain::check_loaded` and refuses it on error.

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
use saiife_touch::app::uv_credible;
use saiife_touch::verify::verify_parts;
use saiife_touch::{Assertion, TouchError};

use crate::diff::{diff, kind_matches, Diff};
use crate::error::OrgError;
use crate::recovery::RECOVERY_DELAY;
pub use crate::rp::{RP_APP, RP_CLI, RP_HUB, RP_WEB};
use crate::state::{Kind, Member, OrgState, Role};
use crate::statement::{OrgSig, SignedStatement, Statement};
use serde::{Deserialize, Serialize};

/// A verified head: the statement a machine holds and verifies forward from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Head {
    /// Hash of the genesis statement.
    pub org_id: String,
    pub statement: Statement,
    pub hash: String,
    /// The `issued_at` of the last statement that renewed the roster:
    /// genesis, a pin, a grant (renewals included: they are app or CLI
    /// only), an owner cancel or an activated recovery. A statement that
    /// only removes power (a Workspace removal, a member's own trim) keeps
    /// the previous value, so it can't extend `lookup::fresh` (spec 8.2).
    pub renewed_at: u64,
}

impl Head {
    /// The head a machine trusts at join or repin (spec 5.2, 6.1), on the
    /// fingerprint its local admin typed, in order:
    /// - `Statement::check` and `OrgState::validate` (`Malformed`);
    /// - `valid_from` at most `MAX_SKEW` ahead of `now` (`NotYetValid`);
    /// - at seq 0, `org_id == statement.hash()` (`PinMismatch`);
    /// - `typed_fingerprint`, normalized (`pin::normalize`), equals
    ///   `pin::fingerprint(&org_id, &statement)` (`PinMismatch`).
    ///
    /// The six-digit short code is UX only; it never carries trust: an
    /// attacker who sees the statement first can grind it in under a second.
    /// Trust comes from the fingerprint, read from the admin's own CLI or
    /// app, never from the Workspace or any page the hub serves; a y/N
    /// prompt is not enough. `renewed_at` is the statement's `issued_at`. No
    /// signature or expiry check: the typed fingerprint is the trust;
    /// freshness still applies (`lookup::fresh`).
    pub fn pin(
        statement: Statement,
        org_id: String,
        typed_fingerprint: &str,
        now: u64,
    ) -> Result<Head, OrgError> {
        check_shape(&statement)?;
        if statement.valid_from > now.saturating_add(MAX_SKEW) {
            return Err(OrgError::NotYetValid);
        }
        if statement.seq == 0 && org_id != statement.hash() {
            return Err(OrgError::PinMismatch);
        }
        let want = crate::pin::fingerprint(&org_id, &statement)?;
        if !crate::pin::matches(typed_fingerprint, &want) {
            return Err(OrgError::PinMismatch);
        }
        Ok(Head {
            org_id,
            hash: statement.hash(),
            renewed_at: statement.issued_at,
            statement,
        })
    }

    /// For a head a daemon deserialized from disk: re-runs `Statement::check`
    /// and `OrgState::validate` on the statement and requires
    /// `hash == statement.hash()`. Any failure is `Malformed`. See
    /// `recovery::Chain::check_loaded`.
    pub fn check_loaded(&self) -> Result<(), OrgError> {
        check_shape(&self.statement)?;
        if self.hash != self.statement.hash() {
            return Err(OrgError::Malformed);
        }
        Ok(())
    }
}

/// The most signatures a statement may carry (the hub contract's cap).
pub const MAX_SIGS: usize = 16;
/// The longest `valid_until - issued_at`.
pub const MAX_VALIDITY: u64 = 30 * 86_400;
/// How far `issued_at` may lie ahead of the verifier's clock.
pub const MAX_SKEW: u64 = 300;

/// At most `MAX_SIGS` signatures, checked before anything else so an
/// untrusted statement can't buy unbounded signature verifications.
fn check_sig_count(s: &SignedStatement) -> Result<(), OrgError> {
    if s.sigs.len() > MAX_SIGS {
        return Err(OrgError::Malformed);
    }
    Ok(())
}

/// `check`, then `validate` on the carried state.
fn check_shape(st: &Statement) -> Result<(), OrgError> {
    st.check()?;
    st.state.validate()
}

/// `valid_from <= valid_until`, `valid_until - issued_at <= MAX_VALIDITY`,
/// `issued_at <= now + MAX_SKEW` and `valid_until <= now + MAX_VALIDITY`.
fn check_window(st: &Statement, now: u64) -> Result<(), OrgError> {
    let span = st
        .valid_until
        .checked_sub(st.issued_at)
        .ok_or(OrgError::Malformed)?;
    if span > MAX_VALIDITY
        || st.valid_from > st.valid_until
        || st.issued_at > now.saturating_add(MAX_SKEW)
        || st.valid_until > now.saturating_add(MAX_VALIDITY)
    {
        return Err(OrgError::Malformed);
    }
    Ok(())
}

/// Verifies one touch against `roster`: the named member must hold the
/// asserting credential there. `web_ok` says whether a `workspace.saiife.com`
/// credential may sign this statement. An app credential never signs (no
/// verified evidence in a roster until TR2a). Returns the member.
fn verify_touch<'a>(
    roster: &'a OrgState,
    member: &str,
    asr: &Assertion,
    challenge: &[u8; 32],
    web_ok: bool,
) -> Result<&'a Member, OrgError> {
    let unknown = OrgError::Touch(TouchError::UnknownCredential);
    let m = roster
        .members
        .iter()
        .find(|m| m.id == member)
        .ok_or(unknown)?;
    let cred = m
        .credentials
        .iter()
        .find(|c| c.id == asr.credential_id())
        .ok_or(unknown)?;
    match cred.rp_id.as_str() {
        RP_HUB => return Err(OrgError::HubRp),
        RP_WEB if !web_ok => return Err(OrgError::WebGrant),
        RP_APP | RP_CLI | RP_WEB => {}
        _ => return Err(OrgError::Touch(TouchError::Mismatch)),
    }
    // An app key signs only with verified evidence a roster can't carry
    // (`validate` refuses `app_attest`), so until TR2a none does.
    if !uv_credible(cred) {
        return Err(OrgError::Touch(TouchError::NotVerified));
    }
    verify_parts(cred, asr, &cred.rp_id, challenge, true)?;
    Ok(m)
}

/// Whether the distinct `signers` (id -> role in the head) cover `d` in a
/// statement of `kind`. `same_window`: the statement keeps the head's
/// `valid_from`/`valid_until`, which the self-removal shortcut needs. A root
/// statement that changes only `policy_threshold` (not the policy body) is
/// covered by `root_threshold` owners in place of `policy_threshold` admins,
/// so owners can remove a compromised admin even when the threshold equals
/// the grant-capable admins and owners.
fn enough(
    head: &OrgState,
    kind: Kind,
    d: &Diff,
    same_window: bool,
    signers: &BTreeMap<&str, Role>,
) -> bool {
    if let (Some(who), true) = (&d.self_removal_of, same_window) {
        if signers.contains_key(who.as_str()) {
            return true;
        }
    }
    let owners = signers.values().filter(|r| **r == Role::Owner).count();
    let admins = signers
        .values()
        .filter(|r| matches!(r, Role::Owner | Role::Admin))
        .count();
    let root_ok = owners >= usize::from(head.root_threshold);
    // Root-threshold owners stand in for policy admins on a threshold repair.
    let policy_ok = !d.touches_policy
        || admins >= usize::from(head.policy_threshold)
        || (kind == Kind::Root && !d.touches_policy_body && root_ok);
    admins >= 1 && (!d.touches_root || root_ok) && policy_ok
}

/// Verifies the genesis statement (`seq` 0): only and every owner it lists
/// signs, at least `root_threshold` of them, through the app or CLI rp.
pub fn verify_genesis(s: &SignedStatement, now: u64) -> Result<Head, OrgError> {
    check_sig_count(s)?;
    let st = &s.statement;
    check_shape(st)?;
    if st.seq != 0 || !st.prev.is_empty() {
        return Err(OrgError::Chain);
    }
    check_window(st, now)?;
    if st.kind != Kind::Root {
        return Err(OrgError::Kind);
    }
    let challenge = st.challenge()?;
    let mut signed = BTreeSet::new();
    for sig in &s.sigs {
        match sig {
            OrgSig::Touch { member, assertion } => {
                // Genesis creates every grant: a web credential is refused.
                let m = verify_touch(&st.state, member, assertion, &challenge, false)?;
                if m.role != Role::Owner {
                    return Err(OrgError::Threshold);
                }
                signed.insert(m.id.as_str());
            }
            OrgSig::Recovery { .. } => return Err(OrgError::Threshold),
        }
    }
    let owners: BTreeSet<&str> = st
        .state
        .members
        .iter()
        .filter(|m| m.role == Role::Owner)
        .map(|m| m.id.as_str())
        .collect();
    if signed != owners || signed.len() < usize::from(st.state.root_threshold) {
        return Err(OrgError::Threshold);
    }
    if now > st.valid_until {
        return Err(OrgError::Expired);
    }
    let hash = st.hash();
    Ok(Head {
        org_id: hash.clone(),
        statement: st.clone(),
        hash,
        renewed_at: st.issued_at,
    })
}

/// Verifies `s` as the statement after `head` (see the module doc for the
/// order of checks) and returns the new head.
///
/// Not for daemons on its own: they go through `recovery::Chain::apply` and
/// `tick`, which refuse everything but an owner cancel while a recovery is
/// pending, and persist the whole `Chain` (`head`, `pending`) atomically.
///
/// The new head's `renewed_at` is `issued_at` when the statement grants
/// (`Diff::grants`), else the old head's.
pub fn verify_next(head: &Head, s: &SignedStatement, now: u64) -> Result<Head, OrgError> {
    check_sig_count(s)?;
    let st = &s.statement;
    let prev = &head.statement;
    check_shape(st)?;

    if st.org != prev.org || prev.seq.checked_add(1) != Some(st.seq) || st.prev != head.hash {
        return Err(OrgError::Chain);
    }
    check_window(st, now)?;

    let d = diff(&prev.state, &st.state, prev.valid_until, st.valid_until);
    if !kind_matches(st.kind, &d) {
        return Err(OrgError::Kind);
    }

    // Spec 6.5: the Workspace signs only roster statements that remove power.
    let web_ok = st.kind == Kind::Roster && !d.grants;
    let challenge = st.challenge()?;
    let mut signers = BTreeMap::new();
    for sig in &s.sigs {
        match sig {
            OrgSig::Touch { member, assertion } => {
                let m = verify_touch(&prev.state, member, assertion, &challenge, web_ok)?;
                signers.insert(m.id.as_str(), m.role);
            }
            // Recovery goes through `verify_recovery` and its delay, never here.
            OrgSig::Recovery { .. } => return Err(OrgError::Threshold),
        }
    }
    let same_window = st.valid_from == prev.valid_from && st.valid_until == prev.valid_until;
    if !enough(&prev.state, st.kind, &d, same_window, &signers) {
        return Err(OrgError::Threshold);
    }

    if now > st.valid_until {
        return Err(OrgError::Expired);
    }
    Ok(Head {
        org_id: head.org_id.clone(),
        statement: st.clone(),
        hash: st.hash(),
        renewed_at: if d.grants {
            st.issued_at
        } else {
            head.renewed_at
        },
    })
}

/// Verifies `s` as a break-glass recovery after `head` (spec 6.4) and returns
/// the head it becomes once its `valid_from` is reached; `recovery::Chain`
/// holds it until then. Checks, stopping at the first failure:
/// 0. shape: `Statement::check` and `OrgState::validate` (`Malformed`);
/// 1. chain, as in `verify_next` (`Chain`); the validity window, as in
///    `verify_next`, plus `valid_from >= issued_at + RECOVERY_DELAY`
///    and `now <= issued_at + RECOVERY_DELAY`: it must reach the machine
///    within 72 h of issue, so a stale or already-cancelled recovery can't be
///    replayed much later to a machine that missed the cancel (`Malformed`).
///    A recovery received late inside that bound (an offline machine) is
///    accepted: `Chain` counts the delay from receipt (the time it keeps in
///    `pending`);
/// 2. kind `root` (`Kind`), and a `recovery_pub` different from the head's,
///    so the used code is retired (`Malformed`);
/// 3. exactly one signature, a `Recovery` one: ASN.1 DER ECDSA P-256 SHA-256
///    over `preimage()` with the head's `recovery_pub` (`Threshold`);
/// 4. freshness (`Expired`).
///
/// The recovery key alone replaces the state, whatever `root_threshold` is.
/// The returned head's `renewed_at` is the statement's `issued_at`.
pub fn verify_recovery(head: &Head, s: &SignedStatement, now: u64) -> Result<Head, OrgError> {
    let st = &s.statement;
    let prev = &head.statement;
    check_shape(st)?;

    if st.org != prev.org || prev.seq.checked_add(1) != Some(st.seq) || st.prev != head.hash {
        return Err(OrgError::Chain);
    }
    check_window(st, now)?;
    let earliest = st
        .issued_at
        .checked_add(RECOVERY_DELAY)
        .ok_or(OrgError::Malformed)?;
    if st.valid_from < earliest || now > earliest {
        return Err(OrgError::Malformed);
    }

    if st.kind != Kind::Root {
        return Err(OrgError::Kind);
    }
    if st.state.recovery_pub == prev.state.recovery_pub {
        return Err(OrgError::Malformed);
    }

    let signature = match s.sigs.as_slice() {
        [OrgSig::Recovery { signature }] => signature,
        _ => return Err(OrgError::Threshold),
    };
    let public = URL_SAFE_NO_PAD
        .decode(&prev.state.recovery_pub)
        .map_err(|_| OrgError::Threshold)?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, public)
        .verify(&st.preimage()?, signature)
        .map_err(|_| OrgError::Threshold)?;

    if now > st.valid_until {
        return Err(OrgError::Expired);
    }
    Ok(Head {
        org_id: head.org_id.clone(),
        statement: st.clone(),
        hash: st.hash(),
        renewed_at: st.issued_at,
    })
}

/// Verifies `s` as an owner's cancel of a pending recovery (spec 6.4) and
/// returns the new head. The only statement accepted while a recovery is
/// pending (see `recovery::Chain::apply`). Checks, stopping at the first
/// failure:
/// 0. a `root` statement carrying the head's state, except that it may set
///    a new `recovery_pub`: cancel and retire the leaked code in one step, so
///    the same code can't freeze the org again. Window fields may change too,
///    a renewal (`Chain`: anything else would move the chain past the
///    recovery);
/// 1. shape, chain and window, as in `verify_next` (`Malformed`, `Chain`),
///    plus `valid_from <= now + MAX_SKEW` (`Malformed`);
/// 2. every signature is a touch from a head member through the app or CLI
///    rp (`HubRp`, `WebGrant`, `Touch`; a recovery signature: `Threshold`).
///    A head can't hold a hub credential (`OrgState::validate`), and the
///    cancel carries the head's members, so a cancel naming one is already
///    `Malformed` at step 1;
/// 3. distinct current owners among the signers (`Threshold`): one is
///    enough for a cancel whose state equals the head's exactly, whatever
///    `root_threshold` is; a cancel that rotates `recovery_pub` needs
///    `root_threshold` of them, as any root change does;
/// 4. freshness (`Expired`).
///
/// The returned head's `renewed_at` is the cancel's `issued_at`.
pub fn verify_cancel(head: &Head, s: &SignedStatement, now: u64) -> Result<Head, OrgError> {
    check_sig_count(s)?;
    let st = &s.statement;
    let prev = &head.statement;
    // Only recovery_pub may differ (a new value, or the same one kept).
    let mut kept = st.state.clone();
    kept.recovery_pub.clone_from(&prev.state.recovery_pub);
    if st.kind != Kind::Root || kept != prev.state {
        return Err(OrgError::Chain);
    }
    check_shape(st)?;
    if st.org != prev.org || prev.seq.checked_add(1) != Some(st.seq) || st.prev != head.hash {
        return Err(OrgError::Chain);
    }
    check_window(st, now)?;
    if st.valid_from > now.saturating_add(MAX_SKEW) {
        return Err(OrgError::Malformed);
    }

    let challenge = st.challenge()?;
    let mut owners = BTreeSet::new();
    for sig in &s.sigs {
        match sig {
            OrgSig::Touch { member, assertion } => {
                let m = verify_touch(&prev.state, member, assertion, &challenge, false)?;
                if m.role == Role::Owner {
                    owners.insert(m.id.as_str());
                }
            }
            OrgSig::Recovery { .. } => return Err(OrgError::Threshold),
        }
    }
    let rotates = st.state.recovery_pub != prev.state.recovery_pub;
    let needed = if rotates {
        usize::from(prev.state.root_threshold)
    } else {
        1
    };
    if owners.len() < needed {
        return Err(OrgError::Threshold);
    }

    if now > st.valid_until {
        return Err(OrgError::Expired);
    }
    Ok(Head {
        org_id: head.org_id.clone(),
        statement: st.clone(),
        hash: st.hash(),
        renewed_at: st.issued_at,
    })
}
