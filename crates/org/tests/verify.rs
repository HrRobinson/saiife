//! verify_genesis / verify_next with real soft-authenticator assertions.

use saiife_org::verify::{
    verify_genesis, verify_next, Head, MAX_VALIDITY, RP_APP, RP_CLI, RP_HUB, RP_WEB,
};
use saiife_org::{Kind, Member, OrgError, OrgSig, OrgState, Role, SignedStatement, Statement};
use saiife_touch::soft::SoftAuthenticator;
use saiife_touch::{Credential, TouchError};

const NOW: u64 = 1_800_000_000;
const WEEK: u64 = 7 * 86_400;
const ORIGIN: &str = "https://workspace.saiife.com";

/// One signing key and the roster credential it answers for.
struct Key {
    soft: SoftAuthenticator,
    cred: Credential,
}

fn key(rp: &str) -> Key {
    let soft = SoftAuthenticator::new_es256();
    let cred = if rp == RP_WEB {
        soft.web_credential(rp, ORIGIN, 0)
    } else {
        soft.credential(rp, 0, "k")
    };
    Key { soft, cred }
}

fn member(id: &str, role: Role, keys: &[&Key]) -> Member {
    Member {
        id: id.into(),
        name: id.into(),
        role,
        credentials: keys.iter().map(|k| k.cred.clone()).collect(),
        device_keys: vec![format!("dk_{id}")],
    }
}

fn state(members: Vec<Member>, root_threshold: u8) -> OrgState {
    let mut members = members;
    members.sort_by(|a, b| a.id.cmp(&b.id));
    OrgState {
        root_threshold,
        policy_threshold: 1,
        members,
        recovery_pub: "RECOVERY".into(),
        policy_sha256: None,
        audit_key: None,
    }
}

fn statement(seq: u64, prev: &str, kind: Kind, state: OrgState, valid_until: u64) -> Statement {
    Statement {
        org: "org_t".into(),
        seq,
        prev: prev.into(),
        kind,
        state,
        issued_at: NOW - 100,
        valid_from: NOW - 100,
        valid_until,
    }
}

fn sign(st: Statement, signers: &[(&str, &Key)]) -> SignedStatement {
    let ch = st.challenge();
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

fn head_of(st: Statement) -> Head {
    Head {
        org_id: "sha256:genesis".into(),
        hash: st.hash(),
        statement: st,
    }
}

/// The next statement after `h`, same `valid_until` (no renewal).
fn next(h: &Head, kind: Kind, state: OrgState) -> Statement {
    statement(
        h.statement.seq + 1,
        &h.hash,
        kind,
        state,
        h.statement.valid_until,
    )
}

/// An org: owner o1 (cli), admin a1 (app + web + hub), member m1 (cli).
struct Org {
    o1: Key,
    a1: Key,
    a1_web: Key,
    a1_hub: Key,
    m1: Key,
    head: Head,
}

fn org() -> Org {
    let (o1, a1, a1_web, a1_hub, m1) = (
        key(RP_CLI),
        key(RP_APP),
        key(RP_WEB),
        key(RP_HUB),
        key(RP_CLI),
    );
    let s = state(
        vec![
            member("o1", Role::Owner, &[&o1]),
            member("a1", Role::Admin, &[&a1, &a1_web, &a1_hub]),
            member("m1", Role::Member, &[&m1]),
        ],
        1,
    );
    let head = head_of(statement(5, "sha256:prev", Kind::Roster, s, NOW + WEEK));
    Org {
        o1,
        a1,
        a1_web,
        a1_hub,
        m1,
        head,
    }
}

fn without(s: &OrgState, id: &str) -> OrgState {
    let mut s = s.clone();
    s.members.retain(|m| m.id != id);
    s
}

fn with(s: &OrgState, m: Member) -> OrgState {
    let mut s = s.clone();
    s.members.push(m);
    s.members.sort_by(|a, b| a.id.cmp(&b.id));
    s
}

// ---- genesis ----

#[test]
fn genesis_ok() {
    let o = key(RP_APP);
    let m = key(RP_CLI);
    let s = state(
        vec![
            member("o", Role::Owner, &[&o]),
            member("m", Role::Member, &[&m]),
        ],
        1,
    );
    let st = statement(0, "", Kind::Root, s, NOW + WEEK);
    let hash = st.hash();
    let h = verify_genesis(&sign(st.clone(), &[("o", &o)]), NOW).unwrap();
    assert_eq!(h.hash, hash);
    assert_eq!(h.org_id, hash);
    assert_eq!(h.statement, st);

    // Same thing signed through the CLI rp.
    let c = key(RP_CLI);
    let s = state(vec![member("o", Role::Owner, &[&c])], 1);
    let st = statement(0, "", Kind::Root, s, NOW + WEEK);
    assert!(verify_genesis(&sign(st, &[("o", &c)]), NOW).is_ok());
}

#[test]
fn genesis_from_web_rp_refused() {
    // The owner also holds a CLI key (validate needs a grant-capable owner),
    // but signs with the web one.
    let c = key(RP_CLI);
    let o = key(RP_WEB);
    let s = state(vec![member("o", Role::Owner, &[&c, &o])], 1);
    let st = statement(0, "", Kind::Root, s, NOW + WEEK);
    assert_eq!(
        verify_genesis(&sign(st, &[("o", &o)]), NOW),
        Err(OrgError::WebGrant)
    );

    let o = key(RP_HUB);
    let s = state(vec![member("o", Role::Owner, &[&c, &o])], 1);
    let st = statement(0, "", Kind::Root, s, NOW + WEEK);
    assert_eq!(
        verify_genesis(&sign(st, &[("o", &o)]), NOW),
        Err(OrgError::HubRp)
    );
}

#[test]
fn genesis_needs_seq0_empty_prev_and_every_owner() {
    let o = key(RP_CLI);
    let o2 = key(RP_CLI);
    let m = key(RP_CLI);
    let s = state(
        vec![
            member("o", Role::Owner, &[&o]),
            member("o2", Role::Owner, &[&o2]),
            member("m", Role::Member, &[&m]),
        ],
        1,
    );
    let st = statement(1, "", Kind::Root, s.clone(), NOW + WEEK);
    assert_eq!(
        verify_genesis(&sign(st, &[("o", &o), ("o2", &o2)]), NOW),
        Err(OrgError::Chain)
    );
    let st = statement(0, "sha256:x", Kind::Root, s.clone(), NOW + WEEK);
    assert_eq!(
        verify_genesis(&sign(st, &[("o", &o), ("o2", &o2)]), NOW),
        Err(OrgError::Chain)
    );
    let st = statement(0, "", Kind::Root, s, NOW + WEEK);
    // A listed owner who did not sign.
    assert_eq!(
        verify_genesis(&sign(st.clone(), &[("o", &o)]), NOW),
        Err(OrgError::Threshold)
    );
    // A non-owner signer.
    assert_eq!(
        verify_genesis(&sign(st.clone(), &[("o", &o), ("o2", &o2), ("m", &m)]), NOW),
        Err(OrgError::Threshold)
    );
    assert!(verify_genesis(&sign(st, &[("o", &o), ("o2", &o2)]), NOW).is_ok());
}

// ---- next: chain ----

#[test]
fn next_ok_admin_adds_member_via_app() {
    let org = org();
    let n = key(RP_APP);
    let st = next(
        &org.head,
        Kind::Roster,
        with(&org.head.statement.state, member("n1", Role::Member, &[&n])),
    );
    let h = verify_next(&org.head, &sign(st.clone(), &[("a1", &org.a1)]), NOW).unwrap();
    assert_eq!(h.org_id, org.head.org_id);
    assert_eq!(h.hash, st.hash());
    assert_eq!(h.statement, st);
}

#[test]
fn wrong_prev_is_chain() {
    let org = org();
    let mut st = next(
        &org.head,
        Kind::Roster,
        without(&org.head.statement.state, "m1"),
    );
    st.prev = "sha256:other".into();
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("a1", &org.a1)]), NOW),
        Err(OrgError::Chain)
    );

    let mut st = next(
        &org.head,
        Kind::Roster,
        without(&org.head.statement.state, "m1"),
    );
    st.org = "org_other".into();
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("a1", &org.a1)]), NOW),
        Err(OrgError::Chain)
    );
}

#[test]
fn lower_seq_is_chain() {
    let org = org();
    for seq in [0, 4, 5, 7] {
        let mut st = next(
            &org.head,
            Kind::Roster,
            without(&org.head.statement.state, "m1"),
        );
        st.seq = seq;
        assert_eq!(
            verify_next(&org.head, &sign(st, &[("a1", &org.a1)]), NOW),
            Err(OrgError::Chain),
            "seq {seq}"
        );
    }
}

// ---- next: signers ----

#[test]
fn same_owner_two_creds_counts_once() {
    let (k1, k2, k3) = (key(RP_CLI), key(RP_APP), key(RP_CLI));
    let s = state(
        vec![
            member("o1", Role::Owner, &[&k1, &k2]),
            member("o2", Role::Owner, &[&k3]),
        ],
        2,
    );
    let head = head_of(statement(3, "sha256:p", Kind::Root, s.clone(), NOW + WEEK));
    let mut ns = s;
    ns.recovery_pub = "NEW".into();
    let st = next(&head, Kind::Root, ns);
    assert_eq!(
        verify_next(&head, &sign(st.clone(), &[("o1", &k1), ("o1", &k2)]), NOW),
        Err(OrgError::Threshold)
    );
    assert!(verify_next(&head, &sign(st, &[("o1", &k1), ("o2", &k3)]), NOW).is_ok());
}

#[test]
fn web_rp_may_remove() {
    let org = org();
    let st = next(
        &org.head,
        Kind::Roster,
        without(&org.head.statement.state, "m1"),
    );
    assert!(verify_next(&org.head, &sign(st, &[("a1", &org.a1_web)]), NOW).is_ok());
}

#[test]
fn web_rp_remove_plus_add_is_web_grant() {
    let org = org();
    let n = key(RP_APP);
    let st = next(
        &org.head,
        Kind::Roster,
        with(
            &without(&org.head.statement.state, "m1"),
            member("n1", Role::Member, &[&n]),
        ),
    );
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("a1", &org.a1_web)]), NOW),
        Err(OrgError::WebGrant)
    );
}

#[test]
fn web_rp_renewal_is_web_grant() {
    let org = org();
    let mut st = next(&org.head, Kind::Roster, org.head.statement.state.clone());
    st.valid_until += 86_400;
    assert_eq!(
        verify_next(&org.head, &sign(st.clone(), &[("a1", &org.a1_web)]), NOW),
        Err(OrgError::WebGrant)
    );
    // The same renewal through the app is fine.
    assert!(verify_next(&org.head, &sign(st, &[("a1", &org.a1)]), NOW).is_ok());
}

#[test]
fn hub_rp_always_refused() {
    let org = org();
    let st = next(
        &org.head,
        Kind::Roster,
        without(&org.head.statement.state, "m1"),
    );
    assert_eq!(
        verify_next(&org.head, &sign(st.clone(), &[("a1", &org.a1_hub)]), NOW),
        Err(OrgError::HubRp)
    );
    // Even next to a valid signature.
    assert_eq!(
        verify_next(
            &org.head,
            &sign(st, &[("a1", &org.a1), ("a1", &org.a1_hub)]),
            NOW
        ),
        Err(OrgError::HubRp)
    );
}

#[test]
fn self_removal_by_member_ok() {
    let org = org();
    let st = next(
        &org.head,
        Kind::Roster,
        without(&org.head.statement.state, "m1"),
    );
    assert!(verify_next(&org.head, &sign(st, &[("m1", &org.m1)]), NOW).is_ok());

    // Another member can't remove m1.
    let org = org_with_second_member();
    let st = next(
        &org.0.head,
        Kind::Roster,
        without(&org.0.head.statement.state, "m1"),
    );
    assert_eq!(
        verify_next(&org.0.head, &sign(st, &[("m2", &org.1)]), NOW),
        Err(OrgError::Threshold)
    );
}

fn org_with_second_member() -> (Org, Key) {
    let mut o = org();
    let m2 = key(RP_CLI);
    let s = with(&o.head.statement.state, member("m2", Role::Member, &[&m2]));
    let mut st = o.head.statement.clone();
    st.state = s;
    o.head = head_of(st);
    (o, m2)
}

#[test]
fn owner_self_removal_ok_with_enough_owners_left() {
    let (k1, k2, k3) = (key(RP_CLI), key(RP_CLI), key(RP_CLI));
    let s = state(
        vec![
            member("o1", Role::Owner, &[&k1]),
            member("o2", Role::Owner, &[&k2]),
            member("o3", Role::Owner, &[&k3]),
        ],
        2,
    );
    let head = head_of(statement(3, "sha256:p", Kind::Root, s.clone(), NOW + WEEK));
    let st = next(&head, Kind::Roster, without(&s, "o3"));
    assert!(verify_next(&head, &sign(st, &[("o3", &k3)]), NOW).is_ok());
}

#[test]
fn member_cannot_add_member() {
    let org = org();
    let n = key(RP_APP);
    let st = next(
        &org.head,
        Kind::Roster,
        with(&org.head.statement.state, member("n1", Role::Member, &[&n])),
    );
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("m1", &org.m1)]), NOW),
        Err(OrgError::Threshold)
    );
}

#[test]
fn signer_from_next_state_not_head_is_refused() {
    let org = org();
    // A new member signs their own addition.
    let n = key(RP_APP);
    let st = next(
        &org.head,
        Kind::Roster,
        with(&org.head.statement.state, member("n1", Role::Member, &[&n])),
    );
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("n1", &n)]), NOW),
        Err(OrgError::Touch(TouchError::UnknownCredential))
    );

    // The owner signs a root change with a credential added in it.
    let fresh = key(RP_CLI);
    let mut s = org.head.statement.state.clone();
    let o1 = s.members.iter_mut().find(|m| m.id == "o1").unwrap();
    o1.credentials.push(fresh.cred.clone());
    let st = next(&org.head, Kind::Root, s);
    assert_eq!(
        verify_next(&org.head, &sign(st.clone(), &[("o1", &fresh)]), NOW),
        Err(OrgError::Touch(TouchError::UnknownCredential))
    );
    assert!(verify_next(&org.head, &sign(st, &[("o1", &org.o1)]), NOW).is_ok());
}

#[test]
fn credential_must_belong_to_named_member() {
    let org = org();
    let st = next(
        &org.head,
        Kind::Roster,
        without(&org.head.statement.state, "m1"),
    );
    // a1's key claimed as m1's.
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("m1", &org.a1)]), NOW),
        Err(OrgError::Touch(TouchError::UnknownCredential))
    );
}

#[test]
fn no_uv_is_refused() {
    let mut org = org();
    org.a1.soft.uv = false;
    let st = next(
        &org.head,
        Kind::Roster,
        without(&org.head.statement.state, "m1"),
    );
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("a1", &org.a1)]), NOW),
        Err(OrgError::Touch(TouchError::NotVerified))
    );
}

#[test]
fn recovery_sig_is_threshold_here() {
    let org = org();
    let st = next(
        &org.head,
        Kind::Roster,
        without(&org.head.statement.state, "m1"),
    );
    let mut ss = sign(st, &[]);
    ss.sigs.push(OrgSig::Recovery {
        signature: vec![1, 2, 3],
    });
    assert_eq!(verify_next(&org.head, &ss, NOW), Err(OrgError::Threshold));
}

#[test]
fn wrong_kind_is_kind() {
    let org = org();
    let st = next(
        &org.head,
        Kind::Policy,
        without(&org.head.statement.state, "m1"),
    );
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("a1", &org.a1)]), NOW),
        Err(OrgError::Kind)
    );
}

// ---- next: time ----

#[test]
fn expired_head_refused() {
    let org = org();
    let st = next(
        &org.head,
        Kind::Roster,
        without(&org.head.statement.state, "m1"),
    );
    let until = st.valid_until;
    let ss = sign(st, &[("a1", &org.a1)]);
    assert!(verify_next(&org.head, &ss, until).is_ok());
    assert_eq!(
        verify_next(&org.head, &ss, until + 1),
        Err(OrgError::Expired)
    );
}

#[test]
fn validity_over_30_days_malformed() {
    let org = org();
    let mut st = next(&org.head, Kind::Roster, org.head.statement.state.clone());
    st.valid_until = st.issued_at + MAX_VALIDITY + 1;
    assert_eq!(
        verify_next(&org.head, &sign(st.clone(), &[("a1", &org.a1)]), NOW),
        Err(OrgError::Malformed)
    );
    st.valid_until = st.issued_at + MAX_VALIDITY;
    assert!(verify_next(&org.head, &sign(st.clone(), &[("a1", &org.a1)]), NOW).is_ok());

    // valid_from after valid_until, and valid_until before issued_at.
    let mut bad = st.clone();
    bad.valid_from = bad.valid_until + 1;
    assert_eq!(
        verify_next(&org.head, &sign(bad, &[("a1", &org.a1)]), NOW),
        Err(OrgError::Malformed)
    );
    let mut bad = st;
    bad.issued_at = bad.valid_until + 1;
    assert_eq!(
        verify_next(&org.head, &sign(bad, &[("a1", &org.a1)]), NOW),
        Err(OrgError::Malformed)
    );
}

// ---- OrgState::validate ----

#[test]
fn duplicate_member_id_malformed() {
    let org = org();
    let n = key(RP_APP);
    let st = next(
        &org.head,
        Kind::Roster,
        with(&org.head.statement.state, member("m1", Role::Member, &[&n])),
    );
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("a1", &org.a1)]), NOW),
        Err(OrgError::Malformed)
    );
}

#[test]
fn duplicate_credential_across_members_malformed() {
    let org = org();
    let st = next(
        &org.head,
        Kind::Roster,
        with(
            &org.head.statement.state,
            member("n1", Role::Member, &[&org.m1]),
        ),
    );
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("a1", &org.a1)]), NOW),
        Err(OrgError::Malformed)
    );

    // Duplicate device key across members.
    let n = key(RP_APP);
    let mut nm = member("n1", Role::Member, &[&n]);
    nm.device_keys = vec!["dk_m1".into()];
    let st = next(&org.head, Kind::Roster, with(&org.head.statement.state, nm));
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("a1", &org.a1)]), NOW),
        Err(OrgError::Malformed)
    );
}

#[test]
fn owner_self_removal_below_threshold_malformed() {
    let (k1, k2) = (key(RP_CLI), key(RP_CLI));
    let s = state(
        vec![
            member("o1", Role::Owner, &[&k1]),
            member("o2", Role::Owner, &[&k2]),
        ],
        2,
    );
    let head = head_of(statement(3, "sha256:p", Kind::Root, s.clone(), NOW + WEEK));
    let st = next(&head, Kind::Roster, without(&s, "o2"));
    assert_eq!(
        verify_next(&head, &sign(st, &[("o2", &k2)]), NOW),
        Err(OrgError::Malformed)
    );

    // The last owner can't leave either.
    let s = state(vec![member("o1", Role::Owner, &[&k1])], 1);
    let head = head_of(statement(3, "sha256:p", Kind::Root, s.clone(), NOW + WEEK));
    let st = next(&head, Kind::Roster, without(&s, "o1"));
    assert_eq!(
        verify_next(&head, &sign(st, &[("o1", &k1)]), NOW),
        Err(OrgError::Malformed)
    );
}

#[test]
fn zero_threshold_malformed() {
    let org = org();
    let mut s = org.head.statement.state.clone();
    s.root_threshold = 0;
    let st = next(&org.head, Kind::Root, s);
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("o1", &org.o1)]), NOW),
        Err(OrgError::Malformed)
    );
    let mut s = org.head.statement.state.clone();
    s.policy_threshold = 0;
    let st = next(&org.head, Kind::Root, s);
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("o1", &org.o1)]), NOW),
        Err(OrgError::Malformed)
    );

    // Genesis too.
    let o = key(RP_CLI);
    let mut s = state(vec![member("o", Role::Owner, &[&o])], 1);
    s.root_threshold = 0;
    let st = statement(0, "", Kind::Root, s, NOW + WEEK);
    assert_eq!(
        verify_genesis(&sign(st, &[("o", &o)]), NOW),
        Err(OrgError::Malformed)
    );
}

#[test]
fn oversized_org_id_malformed() {
    let org = org();
    let mut st = next(
        &org.head,
        Kind::Roster,
        without(&org.head.statement.state, "m1"),
    );
    st.org = "a".repeat(u16::MAX as usize + 1);
    // Can't sign it (preimage would panic); untrusted input must not panic.
    let ss = SignedStatement {
        statement: st,
        sigs: vec![],
    };
    assert_eq!(verify_next(&org.head, &ss, NOW), Err(OrgError::Malformed));
    assert_eq!(verify_genesis(&ss, NOW), Err(OrgError::Malformed));
}

#[test]
fn policy_change_needs_policy_threshold() {
    let mut org = org();
    org.head.statement.state.policy_threshold = 2;
    org.head = head_of(org.head.statement.clone());
    let mut s = org.head.statement.state.clone();
    s.policy_sha256 = Some("sha256:pol".into());
    let st = next(&org.head, Kind::Policy, s);
    assert_eq!(
        verify_next(&org.head, &sign(st.clone(), &[("a1", &org.a1)]), NOW),
        Err(OrgError::Threshold)
    );
    // A member's signature does not count toward it.
    assert_eq!(
        verify_next(
            &org.head,
            &sign(st.clone(), &[("a1", &org.a1), ("m1", &org.m1)]),
            NOW
        ),
        Err(OrgError::Threshold)
    );
    assert!(verify_next(
        &org.head,
        &sign(st, &[("a1", &org.a1), ("o1", &org.o1)]),
        NOW
    )
    .is_ok());
}

// ---- fix round 1 ----

/// `org()` with `extra` added to member `id` in the head.
fn org_with_key(id: &str, extra: &Key) -> Org {
    let mut o = org();
    let mut st = o.head.statement.clone();
    let m = st.state.members.iter_mut().find(|m| m.id == id).unwrap();
    m.credentials.push(extra.cred.clone());
    o.head = head_of(st);
    o
}

#[test]
fn owners_with_only_web_creds_below_threshold_malformed() {
    let org = org();
    let w = key(RP_WEB);
    let mut s = with(&org.head.statement.state, member("o2", Role::Owner, &[&w]));
    s.root_threshold = 2;
    let st = next(&org.head, Kind::Root, s);
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("o1", &org.o1)]), NOW),
        Err(OrgError::Malformed)
    );

    // The same with a CLI key on o2 is fine.
    let c = key(RP_CLI);
    let mut s = with(
        &org.head.statement.state,
        member("o2", Role::Owner, &[&c, &w]),
    );
    s.root_threshold = 2;
    let st = next(&org.head, Kind::Root, s);
    assert!(verify_next(&org.head, &sign(st, &[("o1", &org.o1)]), NOW).is_ok());
}

#[test]
fn policy_threshold_above_signers_malformed() {
    // Grant-capable admins and owners: o1 (cli) and a1 (app).
    let org = org();
    let mut s = org.head.statement.state.clone();
    s.policy_threshold = 3;
    let st = next(&org.head, Kind::Policy, s);
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("a1", &org.a1)]), NOW),
        Err(OrgError::Malformed)
    );

    // An admin with only a web key does not count either.
    let w = key(RP_WEB);
    let mut s = with(&org.head.statement.state, member("a2", Role::Admin, &[&w]));
    s.policy_threshold = 3;
    let st = next(&org.head, Kind::Root, s);
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("o1", &org.o1)]), NOW),
        Err(OrgError::Malformed)
    );
}

#[test]
fn future_issued_at_malformed() {
    let org = org();
    let mut st = next(
        &org.head,
        Kind::Roster,
        without(&org.head.statement.state, "m1"),
    );
    st.issued_at = NOW + 301;
    st.valid_from = st.issued_at;
    assert_eq!(
        verify_next(&org.head, &sign(st.clone(), &[("a1", &org.a1)]), NOW),
        Err(OrgError::Malformed)
    );
    // Within the skew is fine.
    st.issued_at = NOW + 300;
    st.valid_from = st.issued_at;
    assert!(verify_next(&org.head, &sign(st, &[("a1", &org.a1)]), NOW).is_ok());
}

#[test]
fn valid_until_beyond_now_plus_max_malformed() {
    let org = org();
    let mut st = next(&org.head, Kind::Roster, org.head.statement.state.clone());
    // A span of exactly MAX_VALIDITY, but the verifier's clock is behind.
    st.valid_until = st.issued_at + MAX_VALIDITY;
    let ss = sign(st.clone(), &[("a1", &org.a1)]);
    let behind = st.issued_at - 100;
    assert_eq!(
        verify_next(&org.head, &ss, behind),
        Err(OrgError::Malformed)
    );
    assert!(verify_next(&org.head, &ss, NOW).is_ok());
}

#[test]
fn self_removal_that_shortens_valid_until_needs_admin() {
    let org = org();
    let mut st = next(
        &org.head,
        Kind::Roster,
        without(&org.head.statement.state, "m1"),
    );
    st.valid_until = NOW + 60;
    assert_eq!(
        verify_next(&org.head, &sign(st.clone(), &[("m1", &org.m1)]), NOW),
        Err(OrgError::Threshold)
    );
    assert!(verify_next(&org.head, &sign(st.clone(), &[("a1", &org.a1)]), NOW).is_ok());

    // A moved valid_from also loses the shortcut.
    let mut st = next(
        &org.head,
        Kind::Roster,
        without(&org.head.statement.state, "m1"),
    );
    st.valid_from += 1;
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("m1", &org.m1)]), NOW),
        Err(OrgError::Threshold)
    );
}

#[test]
fn web_signed_threshold_raise_is_web_grant() {
    let org = org();
    // Raising a threshold grants nothing, but a policy statement is app/CLI only.
    let mut s = org.head.statement.state.clone();
    s.policy_threshold = 2;
    let st = next(&org.head, Kind::Policy, s);
    assert_eq!(
        verify_next(&org.head, &sign(st.clone(), &[("a1", &org.a1_web)]), NOW),
        Err(OrgError::WebGrant)
    );
    assert!(verify_next(&org.head, &sign(st, &[("a1", &org.a1)]), NOW).is_ok());

    // A removal carried as a root statement is refused from the web too.
    let st = next(
        &org.head,
        Kind::Root,
        without(&org.head.statement.state, "m1"),
    );
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("a1", &org.a1_web)]), NOW),
        Err(OrgError::WebGrant)
    );
}

#[test]
fn unknown_rp_id_is_touch_mismatch() {
    let odd = key("example.com");
    let org = org_with_key("a1", &odd);
    let st = next(
        &org.head,
        Kind::Roster,
        without(&org.head.statement.state, "m1"),
    );
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("a1", &odd)]), NOW),
        Err(OrgError::Touch(TouchError::Mismatch))
    );
}

// ---- ruling: owners repair policy_threshold ----

#[test]
fn root_can_lower_policy_threshold_and_remove_admin() {
    // Grant-capable admins and owners: o1, a1, a2, and policy_threshold 3.
    let mut org = org();
    let a2 = key(RP_APP);
    let mut st = org.head.statement.clone();
    st.state = with(&st.state, member("a2", Role::Admin, &[&a2]));
    st.state.policy_threshold = 3;
    org.head = head_of(st);

    // a2 is compromised. Removing a2 alone leaves 2 signers for 3: refused.
    let bad = next(
        &org.head,
        Kind::Root,
        without(&org.head.statement.state, "a2"),
    );
    assert_eq!(
        verify_next(&org.head, &sign(bad, &[("o1", &org.o1)]), NOW),
        Err(OrgError::Malformed)
    );
    // The owner lowers policy_threshold and removes a2 in one root statement.
    let mut s = without(&org.head.statement.state, "a2");
    s.policy_threshold = 2;
    let st = next(&org.head, Kind::Root, s);
    let h = verify_next(&org.head, &sign(st.clone(), &[("o1", &org.o1)]), NOW).unwrap();
    assert_eq!(h.statement, st);
    // An admin can't: it touches root.
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("a1", &org.a1)]), NOW),
        Err(OrgError::Threshold)
    );

    // A threshold-only root statement still needs root_threshold owners.
    let mut s = org.head.statement.state.clone();
    s.policy_threshold = 1;
    let st = next(&org.head, Kind::Root, s);
    assert_eq!(
        verify_next(&org.head, &sign(st.clone(), &[("a1", &org.a1)]), NOW),
        Err(OrgError::Threshold)
    );
    assert!(verify_next(&org.head, &sign(st, &[("o1", &org.o1)]), NOW).is_ok());

    // A root statement that changes the policy body still needs policy_threshold admins.
    let mut s = org.head.statement.state.clone();
    s.policy_sha256 = Some("sha256:pol".into());
    let st = next(&org.head, Kind::Root, s);
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("o1", &org.o1)]), NOW),
        Err(OrgError::Threshold)
    );
}
