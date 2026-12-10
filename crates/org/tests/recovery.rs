//! Break-glass recovery: the raw P-256 path, the 72 h window and cancel.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use saiife_org::recovery::{Applied, Chain, RECOVERY_DELAY};
use saiife_org::verify::{verify_next, Head, MAX_SKEW, RP_APP, RP_CLI, RP_HUB, RP_WEB};
use saiife_org::{Kind, Member, OrgError, OrgSig, OrgState, Role, SignedStatement, Statement};
use saiife_touch::soft::SoftAuthenticator;
use saiife_touch::{Credential, TouchError};

const NOW: u64 = 1_800_000_000;
const WEEK: u64 = 7 * 86_400;
const ORIGIN: &str = "https://workspace.saiife.com";

/// A touch key and its roster credential.
struct Key {
    soft: SoftAuthenticator,
    cred: Credential,
}

fn key() -> Key {
    let soft = SoftAuthenticator::new_es256();
    let cred = soft.credential(RP_CLI, 0, "k");
    Key { soft, cred }
}

/// A Workspace (web rp) key.
fn web_key() -> Key {
    let soft = SoftAuthenticator::new_es256();
    let cred = soft.web_credential(RP_WEB, ORIGIN, 0);
    Key { soft, cred }
}

/// A hub sign-in passkey (rp `saiife.com`).
fn hub_key() -> Key {
    let soft = SoftAuthenticator::new_es256();
    let cred = soft.credential(RP_HUB, 0, "k");
    Key { soft, cred }
}

/// A recovery key pair and its base64url SEC1 public key.
struct RecoveryKey {
    pair: EcdsaKeyPair,
    public: String,
}

fn recovery_key() -> RecoveryKey {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let public = URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());
    RecoveryKey { pair, public }
}

/// A well-formed device key for member `id` (distinct per id).
fn dk(id: &str) -> String {
    let mut b = vec![0u8; 65];
    b[0] = 0x04;
    b[1] = id.len() as u8;
    for (i, x) in b[2..].iter_mut().enumerate() {
        *x = id.as_bytes()[i % id.len()];
    }
    URL_SAFE_NO_PAD.encode(b)
}

/// An app-rp key (no verified evidence: never signs).
fn app_key() -> Key {
    let soft = SoftAuthenticator::new_es256();
    let cred = soft.credential(RP_APP, 0, "k");
    Key { soft, cred }
}

fn member(id: &str, role: Role, keys: &[&Key]) -> Member {
    Member {
        id: id.into(),
        name: id.into(),
        role,
        credentials: keys.iter().map(|k| k.cred.clone()).collect(),
        device_keys: vec![dk(id)],
    }
}

fn state(members: Vec<Member>, recovery_pub: &str) -> OrgState {
    let mut members = members;
    members.sort_by(|a, b| a.id.cmp(&b.id));
    OrgState {
        root_threshold: 1,
        policy_threshold: 1,
        members,
        recovery_pub: recovery_pub.into(),
        policy_sha256: None,
        audit_key: None,
    }
}

/// `st` signed by touch keys.
fn touch(st: Statement, signers: &[(&str, &Key)]) -> SignedStatement {
    let ch = st.challenge().unwrap();
    let sigs = signers
        .iter()
        .map(|(m, k)| {
            let assertion = if k.cred.kind == "webauthn" {
                k.soft.assert_webauthn(&k.cred.rp_id, ORIGIN, &ch)
            } else {
                k.soft.assert_ctap(&k.cred.rp_id, &ch)
            };
            OrgSig::Touch {
                member: (*m).into(),
                assertion,
            }
        })
        .collect();
    SignedStatement {
        statement: st,
        sigs,
    }
}

/// `st` signed by the recovery key alone.
fn recover(st: Statement, rk: &RecoveryKey) -> SignedStatement {
    let sig = rk
        .pair
        .sign(&SystemRandom::new(), &st.preimage().unwrap())
        .unwrap();
    SignedStatement {
        statement: st,
        sigs: vec![OrgSig::Recovery {
            signature: sig.as_ref().to_vec(),
        }],
    }
}

/// An org: owner o1 (cli), its recovery key, and the chain at seq 5.
struct Org {
    o1: Key,
    rk: RecoveryKey,
    chain: Chain,
}

/// A chain whose head (seq 5) carries `state`.
fn chain_at(state: OrgState) -> Chain {
    let st = Statement {
        org: "org_t".into(),
        seq: 5,
        prev: "sha256:prev".into(),
        kind: Kind::Root,
        state,
        issued_at: NOW - 100,
        valid_from: NOW - 100,
        valid_until: NOW + WEEK,
    };
    Chain::new(Head {
        org_id: "sha256:genesis".into(),
        hash: st.hash(),
        renewed_at: st.issued_at,
        statement: st,
    })
}

fn org() -> Org {
    let o1 = key();
    let rk = recovery_key();
    let chain = chain_at(state(vec![member("o1", Role::Owner, &[&o1])], &rk.public));
    Org { o1, rk, chain }
}

/// The recovery after `head`: owner n1 replaces the owners, with a new
/// recovery key, issued at NOW and valid from NOW + RECOVERY_DELAY.
fn recovery_statement(head: &Head, n1: &Key, new_recovery: &str) -> Statement {
    Statement {
        org: head.statement.org.clone(),
        seq: head.statement.seq + 1,
        prev: head.hash.clone(),
        kind: Kind::Root,
        state: state(vec![member("n1", Role::Owner, &[n1])], new_recovery),
        issued_at: NOW,
        valid_from: NOW + RECOVERY_DELAY,
        valid_until: NOW + RECOVERY_DELAY + WEEK,
    }
}

/// The owner cancel: a root statement after `head` with the head's state.
fn noop_root(head: &Head) -> Statement {
    Statement {
        org: head.statement.org.clone(),
        seq: head.statement.seq + 1,
        prev: head.hash.clone(),
        kind: Kind::Root,
        state: head.statement.state.clone(),
        issued_at: NOW,
        valid_from: NOW,
        valid_until: head.statement.valid_until,
    }
}

/// A root statement after `head` that only rotates the recovery key.
fn rotate_recovery(head: &Head, new_recovery: &str) -> Statement {
    let mut state = head.statement.state.clone();
    state.recovery_pub = new_recovery.into();
    Statement {
        org: head.statement.org.clone(),
        seq: head.statement.seq + 1,
        prev: head.hash.clone(),
        kind: Kind::Root,
        state,
        issued_at: NOW,
        valid_from: NOW,
        valid_until: head.statement.valid_until,
    }
}

#[test]
fn recovery_pending_until_delay() {
    let mut o = org();
    let before = o.chain.head.clone();
    let (n1, rk2) = (key(), recovery_key());
    let rec = recover(recovery_statement(&before, &n1, &rk2.public), &o.rk);
    assert_eq!(
        o.chain.apply(rec.clone(), NOW),
        Ok(Applied::PendingRecovery)
    );
    // Not the head yet.
    assert_eq!(o.chain.head, before);
    assert_eq!(o.chain.pending, Some((rec, NOW)));
    for t in [NOW, NOW + RECOVERY_DELAY - 1] {
        assert_eq!(o.chain.tick(t), None, "t {t}");
    }
    assert_eq!(o.chain.head, before);
    assert!(o.chain.pending.is_some());
}

#[test]
fn recovery_activates_after_delay() {
    let mut o = org();
    let (n1, rk2) = (key(), recovery_key());
    let st = recovery_statement(&o.chain.head, &n1, &rk2.public);
    let rec = recover(st.clone(), &o.rk);
    assert_eq!(o.chain.apply(rec, NOW), Ok(Applied::PendingRecovery));

    let at = NOW + RECOVERY_DELAY;
    assert_eq!(o.chain.tick(at), Some(Applied::RecoveryActivated));
    assert_eq!(o.chain.head.statement, st);
    assert_eq!(o.chain.head.hash, st.hash());
    assert_eq!(o.chain.head.org_id, "sha256:genesis");
    assert_eq!(o.chain.pending, None);
    assert_eq!(o.chain.tick(at), None);

    // The new owner signs forward from the recovered head.
    let next = Statement {
        org: st.org.clone(),
        seq: st.seq + 1,
        prev: st.hash(),
        kind: Kind::Roster,
        state: st.state.clone(),
        issued_at: at,
        valid_from: at,
        valid_until: st.valid_until,
    };
    assert_eq!(
        o.chain.apply(touch(next, &[("n1", &n1)]), at),
        Ok(Applied::Advanced)
    );
}

#[test]
fn owner_statement_cancels_recovery() {
    let mut o = org();
    let before = o.chain.head.clone();
    let (n1, rk2, rk3) = (key(), recovery_key(), recovery_key());
    let rec = recover(recovery_statement(&before, &n1, &rk2.public), &o.rk);
    assert_eq!(
        o.chain.apply(rec.clone(), NOW),
        Ok(Applied::PendingRecovery)
    );

    // Within the 72 h the owner signs a root statement with the same state.
    let cancel = touch(noop_root(&before), &[("o1", &o.o1)]);
    assert_eq!(
        o.chain.apply(cancel.clone(), NOW + 3600),
        Ok(Applied::RecoveryCancelled)
    );
    assert_eq!(o.chain.head.statement, cancel.statement);
    assert_eq!(o.chain.pending, None);
    assert_eq!(o.chain.tick(NOW + RECOVERY_DELAY + 1), None);
    assert_eq!(o.chain.head.statement, cancel.statement);

    // The cancelled recovery no longer chains.
    assert_eq!(o.chain.apply(rec, NOW + 3600), Err(OrgError::Chain));

    // Now nothing is pending, the owner can also retire the code later.
    let head = o.chain.head.clone();
    let rotate = touch(rotate_recovery(&head, &rk3.public), &[("o1", &o.o1)]);
    assert_eq!(o.chain.apply(rotate, NOW + 3600), Ok(Applied::Advanced));
}

#[test]
fn admin_statement_while_pending_refused() {
    let (o1, a1, n1) = (key(), key(), key());
    let (rk, rk2) = (recovery_key(), recovery_key());
    let mut chain = chain_at(state(
        vec![
            member("o1", Role::Owner, &[&o1]),
            member("a1", Role::Admin, &[&a1]),
        ],
        &rk.public,
    ));
    let before = chain.head.clone();
    let rec = recover(recovery_statement(&before, &n1, &rk2.public), &rk);
    assert_eq!(chain.apply(rec.clone(), NOW), Ok(Applied::PendingRecovery));

    // A roster statement, even one verify_next would take: refused.
    let mut roster = noop_root(&before);
    roster.kind = Kind::Roster;
    assert_eq!(
        chain.apply(touch(roster, &[("a1", &a1)]), NOW + 3600),
        Err(OrgError::Chain)
    );
    // A state change signed by the admin and the owner: refused.
    let mut st = noop_root(&before);
    st.state.members.retain(|m| m.id != "a1");
    assert_eq!(
        chain.apply(touch(st, &[("a1", &a1), ("o1", &o1)]), NOW + 3600),
        Err(OrgError::Chain)
    );
    // The cancel shape signed by the admin alone: no owner.
    assert_eq!(
        chain.apply(touch(noop_root(&before), &[("a1", &a1)]), NOW + 3600),
        Err(OrgError::Threshold)
    );
    assert_eq!(chain.head, before);
    assert_eq!(chain.pending, Some((rec, NOW)));
}

#[test]
fn single_owner_noop_root_cancels_recovery() {
    let (o1, o2, n1) = (key(), key(), key());
    let (rk, rk2) = (recovery_key(), recovery_key());
    let mut s = state(
        vec![
            member("o1", Role::Owner, &[&o1]),
            member("o2", Role::Owner, &[&o2]),
        ],
        &rk.public,
    );
    s.root_threshold = 2;
    let mut chain = chain_at(s);
    let before = chain.head.clone();
    let rec = recover(recovery_statement(&before, &n1, &rk2.public), &rk);
    assert_eq!(chain.apply(rec, NOW), Ok(Applied::PendingRecovery));

    // One owner of two, renewing the window: enough to cancel.
    let mut st = noop_root(&before);
    st.valid_until = NOW + 2 * WEEK;
    let cancel = touch(st, &[("o2", &o2)]);
    assert_eq!(
        chain.apply(cancel.clone(), NOW + 3600),
        Ok(Applied::RecoveryCancelled)
    );
    assert_eq!(chain.head.statement, cancel.statement);
    assert_eq!(chain.pending, None);
}

#[test]
fn owner_cancel_from_web_refused() {
    let (o1, w1, n1) = (key(), web_key(), key());
    let (rk, rk2) = (recovery_key(), recovery_key());
    let mut chain = chain_at(state(
        vec![member("o1", Role::Owner, &[&o1, &w1])],
        &rk.public,
    ));
    let before = chain.head.clone();
    let rec = recover(recovery_statement(&before, &n1, &rk2.public), &rk);
    assert_eq!(chain.apply(rec.clone(), NOW), Ok(Applied::PendingRecovery));

    assert_eq!(
        chain.apply(touch(noop_root(&before), &[("o1", &w1)]), NOW + 3600),
        Err(OrgError::WebGrant)
    );
    assert_eq!(chain.head, before);
    assert_eq!(chain.pending, Some((rec, NOW)));
    // The same owner through the CLI cancels.
    assert_eq!(
        chain.apply(touch(noop_root(&before), &[("o1", &o1)]), NOW + 3600),
        Ok(Applied::RecoveryCancelled)
    );
}

#[test]
fn owner_statement_after_delay_does_not_cancel() {
    let mut o = org();
    let before = o.chain.head.clone();
    let (n1, rk2) = (key(), recovery_key());
    let st = recovery_statement(&before, &n1, &rk2.public);
    assert_eq!(
        o.chain.apply(recover(st.clone(), &o.rk), NOW),
        Ok(Applied::PendingRecovery)
    );
    // Too late: apply activates the recovery first, so this no longer chains.
    let late = touch(noop_root(&before), &[("o1", &o.o1)]);
    assert_eq!(
        o.chain.apply(late, NOW + RECOVERY_DELAY),
        Err(OrgError::Chain)
    );
    assert_eq!(o.chain.head.statement, st);
    assert_eq!(o.chain.pending, None);
}

#[test]
fn recovery_delay_too_short_malformed() {
    let mut o = org();
    let before = o.chain.head.clone();
    let (n1, rk2) = (key(), recovery_key());
    let mut st = recovery_statement(&before, &n1, &rk2.public);
    st.valid_from = st.issued_at + RECOVERY_DELAY - 1;
    assert_eq!(
        o.chain.apply(recover(st, &o.rk), NOW),
        Err(OrgError::Malformed)
    );
    assert_eq!(o.chain.head, before);
    assert_eq!(o.chain.pending, None);
}

#[test]
fn recovery_must_rotate_recovery_pub() {
    let mut o = org();
    let n1 = key();
    let st = recovery_statement(&o.chain.head, &n1, &o.rk.public);
    assert_eq!(
        o.chain.apply(recover(st, &o.rk), NOW),
        Err(OrgError::Malformed)
    );
    assert_eq!(o.chain.pending, None);
}

#[test]
fn recovery_bad_signature_threshold() {
    let mut o = org();
    let (n1, rk2) = (key(), recovery_key());
    let st = recovery_statement(&o.chain.head, &n1, &rk2.public);

    // Signed by a key that is not the head's recovery key.
    assert_eq!(
        o.chain.apply(recover(st.clone(), &rk2), NOW),
        Err(OrgError::Threshold)
    );
    // Signed over other bytes.
    let mut other = st.clone();
    other.valid_until -= 1;
    let mut forged = recover(other, &o.rk);
    forged.statement = st.clone();
    assert_eq!(o.chain.apply(forged, NOW), Err(OrgError::Threshold));
    // Garbage bytes.
    let junk = SignedStatement {
        statement: st.clone(),
        sigs: vec![OrgSig::Recovery {
            signature: vec![1, 2, 3],
        }],
    };
    assert_eq!(o.chain.apply(junk, NOW), Err(OrgError::Threshold));
    // A good recovery signature next to a touch: not the recovery path.
    let mut mixed = recover(st.clone(), &o.rk);
    mixed.sigs.extend(touch(st.clone(), &[("o1", &o.o1)]).sigs);
    assert_eq!(o.chain.apply(mixed, NOW), Err(OrgError::Threshold));
    assert_eq!(o.chain.pending, None);

    // verify_next never takes a recovery signature, even a good one.
    let good = recover(st, &o.rk);
    assert_eq!(
        verify_next(&o.chain.head, &good, NOW),
        Err(OrgError::Threshold)
    );
}

#[test]
fn second_recovery_while_pending_malformed() {
    let mut o = org();
    let before = o.chain.head.clone();
    let (n1, n2, rk2, rk3) = (key(), key(), recovery_key(), recovery_key());
    let rec = recover(recovery_statement(&before, &n1, &rk2.public), &o.rk);
    assert_eq!(
        o.chain.apply(rec.clone(), NOW),
        Ok(Applied::PendingRecovery)
    );
    let again = recover(recovery_statement(&before, &n2, &rk3.public), &o.rk);
    assert_eq!(o.chain.apply(again, NOW), Err(OrgError::Malformed));
    assert_eq!(o.chain.pending, Some((rec, NOW)));
}

#[test]
fn recovery_must_be_root_kind() {
    let mut o = org();
    let (n1, rk2) = (key(), recovery_key());
    let mut st = recovery_statement(&o.chain.head, &n1, &rk2.public);
    st.kind = Kind::Roster;
    assert_eq!(o.chain.apply(recover(st, &o.rk), NOW), Err(OrgError::Kind));
}

#[test]
fn backdated_recovery_still_waits_72h_from_receipt() {
    let mut o = org();
    let before = o.chain.head.clone();
    let (n1, rk2) = (key(), recovery_key());
    let st = recovery_statement(&before, &n1, &rk2.public);
    // Received MAX_SKEW after issued_at: valid_from alone would allow
    // activation 300 s too early.
    let received = st.issued_at + MAX_SKEW;
    assert_eq!(
        o.chain.apply(recover(st.clone(), &o.rk), received),
        Ok(Applied::PendingRecovery)
    );
    assert_eq!(o.chain.pending.as_ref().unwrap().1, received);
    // valid_from is reached, but not 72 h since this machine received it.
    assert_eq!(o.chain.tick(st.valid_from), None);
    assert_eq!(o.chain.tick(received + RECOVERY_DELAY - 1), None);
    assert_eq!(o.chain.head, before);
    assert_eq!(
        o.chain.tick(received + RECOVERY_DELAY),
        Some(Applied::RecoveryActivated)
    );
    assert_eq!(o.chain.head.statement, st);
}

#[test]
fn late_received_recovery_waits_72h_from_receipt() {
    // A machine that was offline for 2 days receives a normal recovery.
    let mut o = org();
    let before = o.chain.head.clone();
    let (n1, rk2) = (key(), recovery_key());
    let st = recovery_statement(&before, &n1, &rk2.public);
    let received = NOW + 2 * 86_400;
    assert_eq!(
        o.chain.apply(recover(st.clone(), &o.rk), received),
        Ok(Applied::PendingRecovery)
    );
    assert_eq!(o.chain.pending.as_ref().unwrap().1, received);
    assert_eq!(o.chain.tick(st.valid_from), None);
    assert_eq!(o.chain.tick(received + RECOVERY_DELAY - 1), None);
    assert_eq!(o.chain.head, before);
    assert_eq!(
        o.chain.tick(received + RECOVERY_DELAY),
        Some(Applied::RecoveryActivated)
    );
    assert_eq!(o.chain.head.statement, st);

    // A statement signed as if 72 h ago (valid_from = now) is accepted too,
    // but still waits 72 h from receipt.
    let mut o = org();
    let before = o.chain.head.clone();
    let mut st = recovery_statement(&before, &n1, &rk2.public);
    st.issued_at = NOW - RECOVERY_DELAY;
    st.valid_from = NOW;
    st.valid_until = NOW + WEEK;
    assert_eq!(
        o.chain.apply(recover(st.clone(), &o.rk), NOW),
        Ok(Applied::PendingRecovery)
    );
    assert_eq!(o.chain.tick(NOW), None);
    assert_eq!(o.chain.tick(NOW + RECOVERY_DELAY - 1), None);
    assert_eq!(
        o.chain.tick(NOW + RECOVERY_DELAY),
        Some(Applied::RecoveryActivated)
    );
    assert_eq!(o.chain.head.statement, st);
}

#[test]
fn expired_pending_is_dropped() {
    let mut o = org();
    let before = o.chain.head.clone();
    let (n1, rk2) = (key(), recovery_key());
    let mut st = recovery_statement(&before, &n1, &rk2.public);
    st.valid_until = st.valid_from;
    assert_eq!(
        o.chain.apply(recover(st.clone(), &o.rk), NOW),
        Ok(Applied::PendingRecovery)
    );
    // Nobody ticked inside the window: dropped, never activated.
    assert_eq!(o.chain.tick(st.valid_until + 1), None);
    assert_eq!(o.chain.pending, None);
    assert_eq!(o.chain.head, before);
    assert_eq!(o.chain.tick(st.valid_until + 2), None);
    assert_eq!(o.chain.head, before);
}

#[test]
fn owner_cancel_can_rotate_recovery_pub() {
    let mut o = org();
    let before = o.chain.head.clone();
    let (n1, rk2, rk3) = (key(), recovery_key(), recovery_key());
    let rec = recover(recovery_statement(&before, &n1, &rk2.public), &o.rk);
    assert_eq!(o.chain.apply(rec, NOW), Ok(Applied::PendingRecovery));

    // Cancel and retire the leaked code in one step: root_threshold is 1
    // here, so the one owner meets it.
    assert_eq!(before.statement.state.root_threshold, 1);
    let cancel = touch(rotate_recovery(&before, &rk3.public), &[("o1", &o.o1)]);
    assert_eq!(
        o.chain.apply(cancel.clone(), NOW + 3600),
        Ok(Applied::RecoveryCancelled)
    );
    assert_eq!(o.chain.head.statement, cancel.statement);
    assert_eq!(o.chain.head.statement.state.recovery_pub, rk3.public);
    assert_eq!(o.chain.pending, None);
}

#[test]
fn cancel_changing_other_fields_refused() {
    let mut o = org();
    let before = o.chain.head.clone();
    let (n1, rk2, rk3) = (key(), recovery_key(), recovery_key());
    let rec = recover(recovery_statement(&before, &n1, &rk2.public), &o.rk);
    assert_eq!(
        o.chain.apply(rec.clone(), NOW),
        Ok(Applied::PendingRecovery)
    );

    // The policy body.
    let mut st = noop_root(&before);
    st.state.policy_sha256 = Some("sha256:pol".into());
    assert_eq!(
        o.chain.apply(touch(st, &[("o1", &o.o1)]), NOW + 3600),
        Err(OrgError::Chain)
    );
    // A member field.
    let mut st = noop_root(&before);
    st.state.members[0].name = "other".into();
    assert_eq!(
        o.chain.apply(touch(st, &[("o1", &o.o1)]), NOW + 3600),
        Err(OrgError::Chain)
    );
    // A new recovery key plus another change.
    let mut st = rotate_recovery(&before, &rk3.public);
    st.state.audit_key = Some("audit".into());
    assert_eq!(
        o.chain.apply(touch(st, &[("o1", &o.o1)]), NOW + 3600),
        Err(OrgError::Chain)
    );
    assert_eq!(o.chain.head, before);
    assert_eq!(o.chain.pending, Some((rec, NOW)));
}

#[test]
fn old_recovery_code_after_rotating_cancel_threshold() {
    let mut o = org();
    let before = o.chain.head.clone();
    let (n1, rk2, rk3) = (key(), recovery_key(), recovery_key());
    let rec = recover(recovery_statement(&before, &n1, &rk2.public), &o.rk);
    assert_eq!(o.chain.apply(rec, NOW), Ok(Applied::PendingRecovery));
    let cancel = touch(rotate_recovery(&before, &rk3.public), &[("o1", &o.o1)]);
    let at = NOW + 3600;
    assert_eq!(o.chain.apply(cancel, at), Ok(Applied::RecoveryCancelled));

    // The attacker resubmits on the new head with the old code.
    let head = o.chain.head.clone();
    let mut st = recovery_statement(&head, &n1, &rk2.public);
    st.issued_at = at;
    st.valid_from = at + RECOVERY_DELAY;
    st.valid_until = at + RECOVERY_DELAY + WEEK;
    assert_eq!(
        o.chain.apply(recover(st.clone(), &o.rk), at),
        Err(OrgError::Threshold)
    );
    assert_eq!(o.chain.pending, None);
    assert_eq!(o.chain.head, head);
    // The new code still works.
    assert_eq!(
        o.chain.apply(recover(st, &rk3), at),
        Ok(Applied::PendingRecovery)
    );
}

/// Owners o1 and o2 (CLI), root_threshold 2, a recovery pending since NOW.
fn two_owners_pending() -> (Key, Key, Chain) {
    let (o1, o2, n1) = (key(), key(), key());
    let (rk, rk2) = (recovery_key(), recovery_key());
    let mut s = state(
        vec![
            member("o1", Role::Owner, &[&o1]),
            member("o2", Role::Owner, &[&o2]),
        ],
        &rk.public,
    );
    s.root_threshold = 2;
    let mut chain = chain_at(s);
    let rec = recover(recovery_statement(&chain.head, &n1, &rk2.public), &rk);
    assert_eq!(chain.apply(rec, NOW), Ok(Applied::PendingRecovery));
    (o1, o2, chain)
}

#[test]
fn single_owner_rotating_cancel_threshold() {
    let (o1, _o2, mut chain) = two_owners_pending();
    let before = chain.head.clone();
    let rk3 = recovery_key();
    let cancel = touch(rotate_recovery(&before, &rk3.public), &[("o1", &o1)]);
    assert_eq!(chain.apply(cancel, NOW + 3600), Err(OrgError::Threshold));
    assert_eq!(chain.head, before);
    assert!(chain.pending.is_some());
    // The same owner's twin signature does not count twice.
    let cancel = touch(
        rotate_recovery(&before, &rk3.public),
        &[("o1", &o1), ("o1", &o1)],
    );
    assert_eq!(chain.apply(cancel, NOW + 3600), Err(OrgError::Threshold));
    assert!(chain.pending.is_some());
}

#[test]
fn two_owner_rotating_cancel_ok() {
    let (o1, o2, mut chain) = two_owners_pending();
    let before = chain.head.clone();
    let rk3 = recovery_key();
    let cancel = touch(
        rotate_recovery(&before, &rk3.public),
        &[("o1", &o1), ("o2", &o2)],
    );
    assert_eq!(
        chain.apply(cancel.clone(), NOW + 3600),
        Ok(Applied::RecoveryCancelled)
    );
    assert_eq!(chain.head.statement, cancel.statement);
    assert_eq!(chain.head.statement.state.recovery_pub, rk3.public);
    assert_eq!(chain.pending, None);
}

#[test]
fn cancel_with_future_valid_from_malformed() {
    let mut o = org();
    let before = o.chain.head.clone();
    let (n1, rk2) = (key(), recovery_key());
    let rec = recover(recovery_statement(&before, &n1, &rk2.public), &o.rk);
    assert_eq!(o.chain.apply(rec, NOW), Ok(Applied::PendingRecovery));

    let at = NOW + 3600;
    let mut st = noop_root(&before);
    st.valid_from = at + MAX_SKEW + 1;
    assert_eq!(
        o.chain.apply(touch(st, &[("o1", &o.o1)]), at),
        Err(OrgError::Malformed)
    );
    assert!(o.chain.pending.is_some());
    // Within the skew is fine.
    let mut st = noop_root(&before);
    st.valid_from = at + MAX_SKEW;
    assert_eq!(
        o.chain.apply(touch(st, &[("o1", &o.o1)]), at),
        Ok(Applied::RecoveryCancelled)
    );
}

#[test]
fn recovery_received_after_72h_malformed() {
    let mut o = org();
    let before = o.chain.head.clone();
    let (n1, rk2) = (key(), recovery_key());
    let st = recovery_statement(&before, &n1, &rk2.public);
    // One second past 72 h after issue: refused, so it can't be replayed.
    assert_eq!(
        o.chain.apply(
            recover(st.clone(), &o.rk),
            st.issued_at + RECOVERY_DELAY + 1
        ),
        Err(OrgError::Malformed)
    );
    assert_eq!(o.chain.pending, None);
    assert_eq!(o.chain.head, before);
    // At exactly 72 h it is still accepted, and waits 72 h from receipt.
    let at = st.issued_at + RECOVERY_DELAY;
    assert_eq!(
        o.chain.apply(recover(st, &o.rk), at),
        Ok(Applied::PendingRecovery)
    );
    assert_eq!(o.chain.tick(at), None);
}

// ---- final fix wave ----

#[test]
fn unactivatable_recovery_refused() {
    // Received an hour after issue, valid only until its earliest valid_from:
    // receipt + 72 h is past valid_until, so it could never activate.
    let mut o = org();
    let before = o.chain.head.clone();
    let (n1, rk2) = (key(), recovery_key());
    let mut st = recovery_statement(&before, &n1, &rk2.public);
    st.valid_until = st.valid_from;
    let at = NOW + 3600;
    assert_eq!(
        o.chain.apply(recover(st.clone(), &o.rk), at),
        Err(OrgError::Expired)
    );
    assert_eq!(o.chain.pending, None);
    assert_eq!(o.chain.head, before);
    // Received at issue it activates exactly at valid_until: accepted.
    assert_eq!(
        o.chain.apply(recover(st.clone(), &o.rk), NOW),
        Ok(Applied::PendingRecovery)
    );
    assert_eq!(
        o.chain.tick(st.valid_until),
        Some(Applied::RecoveryActivated)
    );
    assert_eq!(o.chain.head.statement, st);
    assert_eq!(o.chain.head.renewed_at, st.issued_at);
}

#[test]
fn chain_round_trips_json() {
    let mut o = org();
    let (n1, rk2) = (key(), recovery_key());
    let rec = recover(recovery_statement(&o.chain.head, &n1, &rk2.public), &o.rk);
    assert_eq!(o.chain.apply(rec, NOW), Ok(Applied::PendingRecovery));
    let json = serde_json::to_string(&o.chain).unwrap();
    let back: Chain = serde_json::from_str(&json).unwrap();
    assert_eq!(back, o.chain);
    // Nothing pending round-trips too.
    let idle = Chain::new(o.chain.head.clone());
    let back: Chain = serde_json::from_str(&serde_json::to_string(&idle).unwrap()).unwrap();
    assert_eq!(back, idle);
    // Unknown fields are refused, on the chain and on the head.
    let mut v = serde_json::to_value(&o.chain).unwrap();
    v["extra"] = serde_json::Value::Bool(true);
    assert!(serde_json::from_value::<Chain>(v).is_err());
    let mut v = serde_json::to_value(&o.chain.head).unwrap();
    v["extra"] = serde_json::Value::Bool(true);
    assert!(serde_json::from_value::<Head>(v).is_err());
}

#[test]
fn cancel_signed_with_hub_credential_refused() {
    // A hand-built head whose owner also lists a hub passkey (validate keeps
    // that out of every real head). The cancel must carry the head's state,
    // so validate refuses it before the hub signature is even looked at.
    let (o1, hub, n1) = (key(), hub_key(), key());
    let (rk, rk2) = (recovery_key(), recovery_key());
    let mut chain = chain_at(state(
        vec![member("o1", Role::Owner, &[&o1, &hub])],
        &rk.public,
    ));
    let before = chain.head.clone();
    let rec = recover(recovery_statement(&before, &n1, &rk2.public), &rk);
    assert_eq!(chain.apply(rec.clone(), NOW), Ok(Applied::PendingRecovery));
    assert_eq!(
        chain.apply(touch(noop_root(&before), &[("o1", &hub)]), NOW + 3600),
        Err(OrgError::Malformed)
    );
    assert_eq!(chain.head, before);
    assert_eq!(chain.pending, Some((rec, NOW)));
}

#[test]
fn owner_app_key_cannot_cancel_recovery() {
    let (o1, app, n1) = (key(), app_key(), key());
    let (rk, rk2) = (recovery_key(), recovery_key());
    let mut chain = chain_at(state(
        vec![member("o1", Role::Owner, &[&o1, &app])],
        &rk.public,
    ));
    let before = chain.head.clone();
    let rec = recover(recovery_statement(&before, &n1, &rk2.public), &rk);
    assert_eq!(chain.apply(rec.clone(), NOW), Ok(Applied::PendingRecovery));
    assert_eq!(
        chain.apply(touch(noop_root(&before), &[("o1", &app)]), NOW + 3600),
        Err(OrgError::Touch(TouchError::NotVerified))
    );
    assert_eq!(chain.head, before);
    assert_eq!(chain.pending, Some((rec, NOW)));
    // The owner's CLI key still cancels.
    assert_eq!(
        chain.apply(touch(noop_root(&before), &[("o1", &o1)]), NOW + 3600),
        Ok(Applied::RecoveryCancelled)
    );
}

#[test]
fn check_loaded_chain() {
    let mut o = org();
    assert_eq!(o.chain.check_loaded(), Ok(()));
    let (n1, rk2) = (key(), recovery_key());
    let rec = recover(recovery_statement(&o.chain.head, &n1, &rk2.public), &o.rk);
    assert_eq!(o.chain.apply(rec, NOW), Ok(Applied::PendingRecovery));
    assert_eq!(o.chain.check_loaded(), Ok(()));

    // A head credential carrying app_attest.
    let mut c = o.chain.clone();
    c.head.statement.state.members[0].credentials[0].app_attest =
        Some(saiife_touch::AppKeyAttestation {
            security: saiife_touch::KeySecurity::StrongBox,
            user_auth: true,
        });
    c.head.hash = c.head.statement.hash();
    assert_eq!(c.check_loaded(), Err(OrgError::Malformed));

    // A wrong head hash.
    let mut c = o.chain.clone();
    c.head.hash = "sha256:00".into();
    assert_eq!(c.check_loaded(), Err(OrgError::Malformed));

    // A bad pending statement.
    let mut c = o.chain.clone();
    c.pending.as_mut().unwrap().0.statement.state.root_threshold = 0;
    assert_eq!(c.check_loaded(), Err(OrgError::Malformed));
}
