//! verify_genesis / verify_next with real soft-authenticator assertions.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use saiife_org::lookup::fresh;
use saiife_org::pin::fingerprint;
use saiife_org::verify::{
    verify_genesis, verify_next, Head, MAX_SKEW, MAX_VALIDITY, RP_APP, RP_CLI, RP_HUB, RP_WEB,
};
use saiife_org::{Kind, Member, OrgError, OrgSig, OrgState, Role, SignedStatement, Statement};
use saiife_touch::soft::SoftAuthenticator;
use saiife_touch::{AppKeyAttestation, Credential, KeySecurity, TouchError};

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
        device_keys: vec![dk(id)],
    }
}

/// A well-formed device key for member `id`: base64url of `0x04`, the id
/// length and the id bytes repeated (distinct per id).
fn dk(id: &str) -> String {
    let mut b = vec![0u8; 65];
    b[0] = 0x04;
    b[1] = id.len() as u8;
    for (i, x) in b[2..].iter_mut().enumerate() {
        *x = id.as_bytes()[i % id.len()];
    }
    URL_SAFE_NO_PAD.encode(b)
}

/// The `n`th extra well-formed device key (distinct from every `dk`).
fn dkn(n: u16) -> String {
    let mut b = vec![0xEE; 65];
    b[0] = 0x04;
    b[1..3].copy_from_slice(&n.to_be_bytes());
    URL_SAFE_NO_PAD.encode(b)
}

/// A well-formed recovery key: base64url of `0x04` and 64 bytes of `n`.
fn rpub(n: u8) -> String {
    let mut b = vec![n; 65];
    b[0] = 0x04;
    URL_SAFE_NO_PAD.encode(b)
}

fn state(members: Vec<Member>, root_threshold: u8) -> OrgState {
    let mut members = members;
    members.sort_by(|a, b| a.id.cmp(&b.id));
    OrgState {
        root_threshold,
        policy_threshold: 1,
        members,
        recovery_pub: rpub(1),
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

/// A head built by hand, without `validate` (tests that need an impossible
/// head use this too).
fn head_of(st: Statement) -> Head {
    Head {
        org_id: "sha256:genesis".into(),
        hash: st.hash(),
        renewed_at: st.issued_at,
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

/// An org: owner o1 (cli), admin a1 (cli + web), member m1 (cli).
struct Org {
    o1: Key,
    a1: Key,
    a1_web: Key,
    m1: Key,
    head: Head,
}

fn org() -> Org {
    let (o1, a1, a1_web, m1) = (key(RP_CLI), key(RP_CLI), key(RP_WEB), key(RP_CLI));
    let s = state(
        vec![
            member("o1", Role::Owner, &[&o1]),
            member("a1", Role::Admin, &[&a1, &a1_web]),
            member("m1", Role::Member, &[&m1]),
        ],
        1,
    );
    let head = head_of(statement(5, "sha256:prev", Kind::Roster, s, NOW + WEEK));
    Org {
        o1,
        a1,
        a1_web,
        m1,
        head,
    }
}

/// `s` with member `id` changed by `f`.
fn edit(s: &OrgState, id: &str, f: impl FnOnce(&mut Member)) -> OrgState {
    let mut s = s.clone();
    f(s.members.iter_mut().find(|m| m.id == id).unwrap());
    s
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
    let o = key(RP_CLI);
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

    // A hub sign-in passkey can't even be listed: validate refuses the
    // state before any signature is looked at.
    let o = key(RP_HUB);
    let s = state(vec![member("o", Role::Owner, &[&c, &o])], 1);
    let st = statement(0, "", Kind::Root, s, NOW + WEEK);
    assert_eq!(
        verify_genesis(&sign(st.clone(), &[("o", &o)]), NOW),
        Err(OrgError::Malformed)
    );
    assert_eq!(
        verify_genesis(&sign(st, &[("o", &c)]), NOW),
        Err(OrgError::Malformed)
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
fn next_ok_admin_adds_member_via_cli() {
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
    let (k1, k2, k3) = (key(RP_CLI), key(RP_CLI), key(RP_CLI));
    let s = state(
        vec![
            member("o1", Role::Owner, &[&k1, &k2]),
            member("o2", Role::Owner, &[&k3]),
        ],
        2,
    );
    let head = head_of(statement(3, "sha256:p", Kind::Root, s.clone(), NOW + WEEK));
    let mut ns = s;
    ns.recovery_pub = rpub(2);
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
fn hub_rp_credential_in_state_malformed() {
    let org = org();
    let hub = key(RP_HUB);
    // Added to the admin: refused by validate, before any signature.
    let s = edit(&org.head.statement.state, "a1", |m| {
        m.credentials.push(hub.cred.clone())
    });
    assert_eq!(s.validate(), Err(OrgError::Malformed));
    let st = next(&org.head, Kind::Root, s);
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("o1", &org.o1)]), NOW),
        Err(OrgError::Malformed)
    );
    // The same root statement with an app key in its place is fine.
    let app = key(RP_APP);
    let s = edit(&org.head.statement.state, "a1", |m| {
        m.credentials.push(app.cred.clone())
    });
    let st = next(&org.head, Kind::Root, s);
    assert!(verify_next(&org.head, &sign(st, &[("o1", &org.o1)]), NOW).is_ok());
    // An unknown rp id is refused the same way.
    let odd = key("example.com");
    let s = edit(&org.head.statement.state, "a1", |m| {
        m.credentials.push(odd.cred.clone())
    });
    assert_eq!(s.validate(), Err(OrgError::Malformed));
}

/// No verified head can hold a hub credential (validate refused it on the
/// way in), so a hub-signed statement can't arise. Defence in depth: on a
/// hand-built head that holds one, the signature is still `HubRp`.
#[test]
fn hub_rp_always_refused() {
    let hub = key(RP_HUB);
    let org = org_with_key("a1", &hub);
    assert_eq!(
        org.head.statement.state.validate(),
        Err(OrgError::Malformed)
    );
    // A valid next state: a1 trims the hub key again (its own removal).
    let s = edit(&org.head.statement.state, "a1", |m| {
        m.credentials.retain(|c| c.rp_id != RP_HUB)
    });
    let st = next(&org.head, Kind::Roster, s);
    assert_eq!(
        verify_next(&org.head, &sign(st.clone(), &[("a1", &hub)]), NOW),
        Err(OrgError::HubRp)
    );
    // Even next to a valid signature.
    assert_eq!(
        verify_next(
            &org.head,
            &sign(st.clone(), &[("a1", &org.a1), ("a1", &hub)]),
            NOW
        ),
        Err(OrgError::HubRp)
    );
    // The app key alone carries it.
    assert!(verify_next(&org.head, &sign(st, &[("a1", &org.a1)]), NOW).is_ok());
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
    nm.device_keys = vec![dk("m1")];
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
    // Grant-capable admins and owners: o1 (cli) and a1 (cli).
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

/// As `hub_rp_always_refused`: an unknown rp id can't reach a verified head;
/// on a hand-built one its signature is still refused.
#[test]
fn unknown_rp_id_is_touch_mismatch() {
    let odd = key("example.com");
    let org = org_with_key("a1", &odd);
    let s = edit(&org.head.statement.state, "a1", |m| {
        m.credentials.retain(|c| c.rp_id != "example.com")
    });
    let st = next(&org.head, Kind::Roster, s);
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
    let a2 = key(RP_CLI);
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
    // (N6: no longer reachable, a root statement may not change it at all.)
    let mut s = org.head.statement.state.clone();
    s.policy_sha256 = Some("sha256:pol".into());
    let st = next(&org.head, Kind::Root, s);
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("o1", &org.o1)]), NOW),
        Err(OrgError::Kind)
    );
}

// ---- final fix wave ----

#[test]
fn unsorted_members_malformed() {
    let org = org();
    let mut s = org.head.statement.state.clone();
    s.members.reverse();
    assert_eq!(s.validate(), Err(OrgError::Malformed));
    // canonical() sorts, so the same signed bytes could carry either order:
    // only the sorted one is accepted.
    let st = next(&org.head, Kind::Roster, s.clone());
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("a1", &org.a1)]), NOW),
        Err(OrgError::Malformed)
    );
    s.members.sort_by(|a, b| a.id.cmp(&b.id));
    assert_eq!(s.validate(), Ok(()));
}

#[test]
fn bad_recovery_pub_malformed() {
    let org = org();
    let mut wrong_tag = vec![0u8; 65];
    wrong_tag[0] = 0x02;
    for bad in [
        String::new(),
        "RECOVERY".to_string(),
        "!!".to_string(),
        URL_SAFE_NO_PAD.encode([4u8; 64]),
        URL_SAFE_NO_PAD.encode([4u8; 66]),
        URL_SAFE_NO_PAD.encode(&wrong_tag),
    ] {
        let mut s = org.head.statement.state.clone();
        s.recovery_pub = bad.clone();
        assert_eq!(s.validate(), Err(OrgError::Malformed), "{bad:?}");
    }
    // Through verify_next, on an owner's root statement.
    let mut s = org.head.statement.state.clone();
    s.recovery_pub = "RECOVERY".into();
    let st = next(&org.head, Kind::Root, s);
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("o1", &org.o1)]), NOW),
        Err(OrgError::Malformed)
    );
    // A well-formed new one is fine.
    let mut s = org.head.statement.state.clone();
    s.recovery_pub = rpub(2);
    let st = next(&org.head, Kind::Root, s);
    assert!(verify_next(&org.head, &sign(st, &[("o1", &org.o1)]), NOW).is_ok());
}

#[test]
fn duplicate_public_key_malformed() {
    let org = org();
    // m1's public key under a new credential id, on a new member.
    let mut dup = org.m1.cred.clone();
    dup.id = vec![0xAB; 16];
    let mut nm = member("n1", Role::Member, &[]);
    nm.credentials = vec![dup];
    let s = with(&org.head.statement.state, nm);
    assert_eq!(s.validate(), Err(OrgError::Malformed));
    let st = next(&org.head, Kind::Roster, s);
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("a1", &org.a1)]), NOW),
        Err(OrgError::Malformed)
    );
    // The same key twice on one member.
    let mut dup = org.a1.cred.clone();
    dup.id = vec![0xCD; 16];
    let s = edit(&org.head.statement.state, "a1", |m| m.credentials.push(dup));
    assert_eq!(s.validate(), Err(OrgError::Malformed));
}

#[test]
fn pin_refuses_invalid_state() {
    let org = org();
    let st = org.head.statement.clone();
    let fp = fingerprint("sha256:genesis", &st).unwrap();
    let h = Head::pin(st.clone(), "sha256:genesis".into(), &fp, NOW).unwrap();
    assert_eq!(h.hash, st.hash());
    assert_eq!(h.renewed_at, st.issued_at);
    assert_eq!(h, org.head);

    let mut bad = st.clone();
    bad.state.root_threshold = 0;
    assert_eq!(
        Head::pin(bad, "sha256:genesis".into(), &fp, NOW),
        Err(OrgError::Malformed)
    );
    let mut bad = st.clone();
    bad.state.members.reverse();
    assert_eq!(
        Head::pin(bad, "sha256:genesis".into(), &fp, NOW),
        Err(OrgError::Malformed)
    );
    let mut bad = st;
    bad.org = "a".repeat(u16::MAX as usize + 1);
    assert_eq!(
        Head::pin(bad, "sha256:genesis".into(), &fp, NOW),
        Err(OrgError::Malformed)
    );
}

#[test]
fn pin_needs_the_fingerprint() {
    let org = org();
    let st = org.head.statement.clone();
    let id = "sha256:genesis";
    let fp = fingerprint(id, &st).unwrap();
    assert_eq!(
        Head::pin(st.clone(), id.into(), &fp, NOW),
        Ok(org.head.clone())
    );
    // Typed with spaces and capitals: the same fingerprint.
    let typed = fp.to_uppercase().replace('-', " ");
    assert_eq!(
        Head::pin(st.clone(), id.into(), &typed, NOW),
        Ok(org.head.clone())
    );
    // One character off.
    let mut off: Vec<char> = fp.chars().collect();
    off[0] = if off[0] == 'a' { 'b' } else { 'a' };
    let off: String = off.into_iter().collect();
    assert_eq!(
        Head::pin(st.clone(), id.into(), &off, NOW),
        Err(OrgError::PinMismatch)
    );
    // Empty, too short, or not base32.
    for bad in ["", "abcde", "00000-00000-00000-00000", &fp[..22]] {
        assert_eq!(
            Head::pin(st.clone(), id.into(), bad, NOW),
            Err(OrgError::PinMismatch),
            "{bad:?}"
        );
    }
    // The fingerprint is bound to the org id.
    let other = fingerprint("sha256:other", &st).unwrap();
    assert_eq!(
        Head::pin(st, id.into(), &other, NOW),
        Err(OrgError::PinMismatch)
    );
}

/// Review focus 1: a hub that serves a statement differing from the real
/// head only in a free field (a member name) is refused, whatever its short
/// code: the typed fingerprint was read from the real head. Pin never
/// consults `short_code`.
#[test]
fn pin_refuses_a_statement_with_the_confirmed_short_code_but_another_fingerprint() {
    let org = org();
    let a = org.head.statement.clone();
    let b = Statement {
        state: edit(&a.state, "m1", |m| m.name = "m1x".into()),
        ..a.clone()
    };
    assert_ne!(a, b);
    let id = "sha256:genesis";
    let fa = fingerprint(id, &a).unwrap();
    assert_ne!(fa, fingerprint(id, &b).unwrap());
    assert_eq!(
        Head::pin(b.clone(), id.into(), &fa, NOW),
        Err(OrgError::PinMismatch)
    );
    // A statement that differs only in `issued_at`: refused too.
    let c = Statement {
        issued_at: a.issued_at + 1,
        ..a
    };
    assert_eq!(
        Head::pin(c, id.into(), &fa, NOW),
        Err(OrgError::PinMismatch)
    );
}

#[test]
fn pin_genesis_org_id_must_be_its_hash() {
    let o = key(RP_CLI);
    let s = state(vec![member("o", Role::Owner, &[&o])], 1);
    let st = statement(0, "", Kind::Root, s, NOW + WEEK);
    let id = st.hash();
    let fp = fingerprint(&id, &st).unwrap();
    let h = Head::pin(st.clone(), id.clone(), &fp, NOW).unwrap();
    assert_eq!(
        (h.org_id.as_str(), h.hash.as_str()),
        (id.as_str(), id.as_str())
    );
    // Another org id, with that id's own fingerprint: still refused.
    let other = "sha256:other".to_string();
    let fp_other = fingerprint(&other, &st).unwrap();
    assert_eq!(
        Head::pin(st, other, &fp_other, NOW),
        Err(OrgError::PinMismatch)
    );
}

#[test]
fn pin_refuses_future_valid_from() {
    let org = org();
    let id = "sha256:genesis";
    let mut st = org.head.statement.clone();
    st.valid_from = NOW + 3600;
    let fp = fingerprint(id, &st).unwrap();
    assert_eq!(
        Head::pin(st.clone(), id.into(), &fp, NOW),
        Err(OrgError::NotYetValid)
    );
    // Shape comes first: a malformed statement is Malformed, not NotYetValid.
    let mut bad = st.clone();
    bad.state.root_threshold = 0;
    assert_eq!(
        Head::pin(bad, id.into(), &fp, NOW),
        Err(OrgError::Malformed)
    );
    // Up to MAX_SKEW ahead is fine.
    st.valid_from = NOW + MAX_SKEW;
    let fp = fingerprint(id, &st).unwrap();
    assert!(Head::pin(st.clone(), id.into(), &fp, NOW).is_ok());
    st.valid_from = NOW + MAX_SKEW + 1;
    let fp = fingerprint(id, &st).unwrap();
    assert_eq!(
        Head::pin(st, id.into(), &fp, NOW),
        Err(OrgError::NotYetValid)
    );
}

#[test]
fn web_removal_with_later_issued_at_does_not_extend_fresh() {
    let org = org();
    assert_eq!(org.head.renewed_at, NOW - 100);
    let mut st = next(
        &org.head,
        Kind::Roster,
        without(&org.head.statement.state, "m1"),
    );
    st.issued_at = NOW;
    let h = verify_next(&org.head, &sign(st, &[("a1", &org.a1_web)]), NOW).unwrap();
    assert_eq!(h.statement.issued_at, NOW);
    assert_eq!(h.renewed_at, NOW - 100);
    // Age counts from NOW - 100: stale past NOW + 900 with max_age 1000.
    assert_eq!(fresh(&h, NOW + 900, 1000), Ok(()));
    assert_eq!(fresh(&h, NOW + 901, 1000), Err(OrgError::Expired));

    // An app renewal (a grant) does move it.
    let mut st = next(&h, Kind::Roster, h.statement.state.clone());
    st.issued_at = NOW;
    st.valid_until += 86_400;
    let h2 = verify_next(&h, &sign(st, &[("a1", &org.a1)]), NOW).unwrap();
    assert_eq!(h2.renewed_at, NOW);
    assert_eq!(fresh(&h2, NOW + 901, 1000), Ok(()));
}

#[test]
fn self_trim_does_not_extend_fresh() {
    let org = org();
    let s = edit(&org.head.statement.state, "m1", |m| m.device_keys.clear());
    let mut st = next(&org.head, Kind::Roster, s);
    st.issued_at = NOW;
    let h = verify_next(&org.head, &sign(st, &[("m1", &org.m1)]), NOW).unwrap();
    assert_eq!(h.statement.issued_at, NOW);
    assert_eq!(h.renewed_at, NOW - 100);
    assert_eq!(fresh(&h, NOW + 901, 1000), Err(OrgError::Expired));
}

#[test]
fn admin_strips_owner_key_needs_owner() {
    let org = org();
    // a1 strips o1's device key: a root change unless o1 signs it.
    let s = edit(&org.head.statement.state, "o1", |m| m.device_keys.clear());
    let st = next(&org.head, Kind::Roster, s);
    assert_eq!(
        verify_next(&org.head, &sign(st.clone(), &[("a1", &org.a1)]), NOW),
        Err(OrgError::Threshold)
    );
    // o1's own trim is still cheap.
    assert!(verify_next(&org.head, &sign(st, &[("o1", &org.o1)]), NOW).is_ok());

    // a1 renames o1: never a roster statement, and a root one needs o1.
    let s = edit(&org.head.statement.state, "o1", |m| {
        m.name = "Mallory".into()
    });
    let st = next(&org.head, Kind::Roster, s.clone());
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("a1", &org.a1)]), NOW),
        Err(OrgError::Kind)
    );
    let st = next(&org.head, Kind::Root, s);
    assert_eq!(
        verify_next(&org.head, &sign(st.clone(), &[("a1", &org.a1)]), NOW),
        Err(OrgError::Threshold)
    );
    assert!(verify_next(&org.head, &sign(st, &[("o1", &org.o1)]), NOW).is_ok());

    // An admin trimming their own web key: their own signature is enough.
    let s = edit(&org.head.statement.state, "a1", |m| {
        m.credentials.retain(|c| c.rp_id != RP_WEB)
    });
    let st = next(&org.head, Kind::Roster, s);
    assert!(verify_next(&org.head, &sign(st, &[("a1", &org.a1)]), NOW).is_ok());
}

#[test]
fn audit_key_signing_rule() {
    let org = org();
    let mut s = org.head.statement.state.clone();
    s.audit_key = Some("audit-pub".into());
    let st = next(&org.head, Kind::AuditKey, s.clone());
    // One admin through the app.
    assert!(verify_next(&org.head, &sign(st.clone(), &[("a1", &org.a1)]), NOW).is_ok());
    // A member: no admin among the signers.
    assert_eq!(
        verify_next(&org.head, &sign(st.clone(), &[("m1", &org.m1)]), NOW),
        Err(OrgError::Threshold)
    );
    // The Workspace: an audit_key statement is app or CLI only.
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("a1", &org.a1_web)]), NOW),
        Err(OrgError::WebGrant)
    );
    // A roster statement can't carry it.
    let st = next(&org.head, Kind::Roster, s);
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("a1", &org.a1)]), NOW),
        Err(OrgError::Kind)
    );
}

#[test]
fn owner_self_removal_from_web_ok() {
    let (k1, k2, w2) = (key(RP_CLI), key(RP_CLI), key(RP_WEB));
    let s = state(
        vec![
            member("o1", Role::Owner, &[&k1]),
            member("o2", Role::Owner, &[&k2, &w2]),
        ],
        1,
    );
    let head = head_of(statement(3, "sha256:p", Kind::Root, s.clone(), NOW + WEEK));
    // Leaving is a roster statement that grants nothing: the web may sign it.
    let st = next(&head, Kind::Roster, without(&s, "o2"));
    let h = verify_next(&head, &sign(st, &[("o2", &w2)]), NOW).unwrap();
    assert!(h.statement.state.members.iter().all(|m| m.id != "o2"));
    // The same removal carried as a root statement is app or CLI only.
    let st = next(&head, Kind::Root, without(&s, "o2"));
    assert_eq!(
        verify_next(&head, &sign(st, &[("o2", &w2)]), NOW),
        Err(OrgError::WebGrant)
    );
}

#[test]
fn policy_kind_lowering_threshold_needs_policy_threshold_admins() {
    let mut org = org();
    org.head.statement.state.policy_threshold = 2;
    org.head = head_of(org.head.statement.clone());
    let mut s = org.head.statement.state.clone();
    s.policy_threshold = 1;
    let st = next(&org.head, Kind::Policy, s);
    // One admin, or one owner: the owners' repair shortcut is root-kind only.
    assert_eq!(
        verify_next(&org.head, &sign(st.clone(), &[("a1", &org.a1)]), NOW),
        Err(OrgError::Threshold)
    );
    assert_eq!(
        verify_next(&org.head, &sign(st.clone(), &[("o1", &org.o1)]), NOW),
        Err(OrgError::Threshold)
    );
    // Lowering a threshold grants: never from the web.
    assert_eq!(
        verify_next(
            &org.head,
            &sign(st.clone(), &[("a1", &org.a1_web), ("o1", &org.o1)]),
            NOW
        ),
        Err(OrgError::WebGrant)
    );
    // policy_threshold (2) admins and owners.
    let h = verify_next(
        &org.head,
        &sign(st, &[("a1", &org.a1), ("o1", &org.o1)]),
        NOW,
    )
    .unwrap();
    assert_eq!(h.statement.state.policy_threshold, 1);
}

// ---- app keys need evidence; roster owner fields pinned ----

fn strongbox() -> AppKeyAttestation {
    AppKeyAttestation {
        security: KeySecurity::StrongBox,
        user_auth: true,
    }
}

#[test]
fn app_attest_in_roster_refused() {
    // A CLI owner credential that carries a declared attestation.
    let mut o = key(RP_CLI);
    o.cred.app_attest = Some(strongbox());
    let s = state(vec![member("o", Role::Owner, &[&o])], 1);
    let st = statement(0, "", Kind::Root, s, NOW + WEEK);
    assert_eq!(
        verify_genesis(&sign(st.clone(), &[("o", &o)]), NOW),
        Err(OrgError::Malformed)
    );
    let fp = fingerprint(&st.hash(), &st).unwrap();
    assert_eq!(
        Head::pin(st.clone(), st.hash(), &fp, NOW).map(|_| ()),
        Err(OrgError::Malformed)
    );

    // An app credential with the same declared attestation, added by a next.
    let org = org();
    let mut app = key(RP_APP);
    app.cred.app_attest = Some(strongbox());
    let st = next(
        &org.head,
        Kind::Roster,
        with(
            &org.head.statement.state,
            member("n1", Role::Member, &[&app]),
        ),
    );
    assert_eq!(
        verify_next(&org.head, &sign(st, &[("a1", &org.a1)]), NOW),
        Err(OrgError::Malformed)
    );
}

#[test]
fn app_cred_without_evidence_cannot_sign() {
    let o1 = key(RP_CLI);
    let app = key(RP_APP);
    let n = key(RP_CLI);
    let s = state(
        vec![
            member("o1", Role::Owner, &[&o1]),
            member("a1", Role::Admin, &[&app]),
        ],
        1,
    );
    let head = head_of(statement(5, "sha256:prev", Kind::Roster, s, NOW + WEEK));
    let st = next(
        &head,
        Kind::Roster,
        with(&head.statement.state, member("n1", Role::Member, &[&n])),
    );
    assert_eq!(
        verify_next(&head, &sign(st.clone(), &[("a1", &app)]), NOW),
        Err(OrgError::Touch(TouchError::NotVerified))
    );
    // The owner's CLI key still signs it.
    assert!(verify_next(&head, &sign(st, &[("o1", &o1)]), NOW).is_ok());
}

#[test]
fn app_only_owner_is_not_grant_capable() {
    let o = key(RP_APP);
    let s = state(vec![member("o", Role::Owner, &[&o])], 1);
    assert_eq!(s.validate(), Err(OrgError::Malformed));
    let st = statement(0, "", Kind::Root, s, NOW + WEEK);
    assert_eq!(
        verify_genesis(&sign(st, &[("o", &o)]), NOW),
        Err(OrgError::Malformed)
    );
}

#[test]
fn owner_uid_nonzero_in_roster_refused() {
    let mut o = key(RP_CLI);
    let s = state(vec![member("o", Role::Owner, &[&o])], 1);
    assert_eq!(s.validate(), Ok(()));
    o.cred.owner_uid = 1000;
    let s = state(vec![member("o", Role::Owner, &[&o])], 1);
    assert_eq!(s.validate(), Err(OrgError::Malformed));
    let st = statement(0, "", Kind::Root, s, NOW + WEEK);
    assert_eq!(
        verify_genesis(&sign(st, &[("o", &o)]), NOW),
        Err(OrgError::Malformed)
    );
}

#[test]
fn owner_sid_in_roster_refused() {
    let mut o = key(RP_CLI);
    o.cred.owner_sid = Some("S-1-5-18".into());
    let s = state(vec![member("o", Role::Owner, &[&o])], 1);
    assert_eq!(s.validate(), Err(OrgError::Malformed));
    let st = statement(0, "", Kind::Root, s, NOW + WEEK);
    assert_eq!(
        verify_genesis(&sign(st, &[("o", &o)]), NOW),
        Err(OrgError::Malformed)
    );
}

// ---- final review fix wave ----

#[test]
fn app_only_admin_does_not_count_toward_policy_threshold() {
    let (o1, adm) = (key(RP_CLI), key(RP_APP));
    let mut s = state(
        vec![
            member("a1", Role::Admin, &[&adm]),
            member("o1", Role::Owner, &[&o1]),
        ],
        1,
    );
    s.policy_threshold = 2;
    assert_eq!(s.validate(), Err(OrgError::Malformed));
    // The same admin on a CLI key counts.
    let adm = key(RP_CLI);
    let mut s = state(
        vec![
            member("a1", Role::Admin, &[&adm]),
            member("o1", Role::Owner, &[&o1]),
        ],
        1,
    );
    s.policy_threshold = 2;
    assert_eq!(s.validate(), Ok(()));
}

#[test]
fn genesis_signed_with_app_key_not_verified() {
    let (cli, app) = (key(RP_CLI), key(RP_APP));
    let s = state(vec![member("o", Role::Owner, &[&cli, &app])], 1);
    assert_eq!(s.validate(), Ok(()));
    let st = statement(0, "", Kind::Root, s, NOW + WEEK);
    assert_eq!(
        verify_genesis(&sign(st.clone(), &[("o", &app)]), NOW),
        Err(OrgError::Touch(TouchError::NotVerified))
    );
    assert!(verify_genesis(&sign(st, &[("o", &cli)]), NOW).is_ok());
}

#[test]
fn more_than_max_sigs_malformed() {
    use saiife_org::verify::MAX_SIGS;
    assert_eq!(MAX_SIGS, 16);
    // next: 17 copies of one valid assertion.
    let org = org();
    let n = key(RP_CLI);
    let st = next(
        &org.head,
        Kind::Roster,
        with(&org.head.statement.state, member("n1", Role::Member, &[&n])),
    );
    let one = sign(st.clone(), &[("a1", &org.a1)]);
    assert!(verify_next(&org.head, &one, NOW).is_ok());
    let mut many = one.clone();
    many.sigs = vec![one.sigs[0].clone(); 17];
    assert_eq!(verify_next(&org.head, &many, NOW), Err(OrgError::Malformed));
    many.sigs.truncate(16);
    assert!(verify_next(&org.head, &many, NOW).is_ok());

    // genesis.
    let o = key(RP_CLI);
    let s = state(vec![member("o", Role::Owner, &[&o])], 1);
    let g = sign(statement(0, "", Kind::Root, s, NOW + WEEK), &[("o", &o)]);
    assert!(verify_genesis(&g, NOW).is_ok());
    let mut many = g.clone();
    many.sigs = vec![g.sigs[0].clone(); 17];
    assert_eq!(verify_genesis(&many, NOW), Err(OrgError::Malformed));
}

/// An org state with owner `o` plus `n - 1` keyless members (n members).
fn big_state(n: usize) -> OrgState {
    let o = key(RP_CLI);
    let mut ms = vec![member("a0000", Role::Owner, &[&o])];
    for i in 1..n {
        ms.push(Member {
            id: format!("m{i:05}"),
            name: "m".into(),
            role: Role::Member,
            credentials: vec![],
            device_keys: vec![],
        });
    }
    state(ms, 1)
}

#[test]
fn member_count_cap() {
    assert_eq!(big_state(1024).validate(), Ok(()));
    assert_eq!(big_state(1025).validate(), Err(OrgError::Malformed));
}

#[test]
fn credentials_per_member_cap() {
    let keys: Vec<Key> = (0..17).map(|_| key(RP_CLI)).collect();
    let refs: Vec<&Key> = keys.iter().collect();
    let s = state(vec![member("o", Role::Owner, &refs[..16])], 1);
    assert_eq!(s.validate(), Ok(()));
    let s = state(vec![member("o", Role::Owner, &refs)], 1);
    assert_eq!(s.validate(), Err(OrgError::Malformed));
}

#[test]
fn device_keys_per_member_cap() {
    let o = key(RP_CLI);
    let mut m = member("o", Role::Owner, &[&o]);
    m.device_keys = (0..16).map(dkn).collect();
    assert_eq!(state(vec![m.clone()], 1).validate(), Ok(()));
    m.device_keys = (0..17).map(dkn).collect();
    assert_eq!(state(vec![m], 1).validate(), Err(OrgError::Malformed));
}

#[test]
fn long_text_malformed() {
    let o = key(RP_CLI);
    let ok = |f: &dyn Fn(&mut Member)| {
        let mut m = member("o", Role::Owner, &[&o]);
        f(&mut m);
        state(vec![m], 1).validate()
    };
    assert_eq!(ok(&|m| m.name = "n".repeat(256)), Ok(()));
    assert_eq!(ok(&|m| m.name = "n".repeat(257)), Err(OrgError::Malformed));
    assert_eq!(ok(&|m| m.id = "i".repeat(256)), Ok(()));
    assert_eq!(ok(&|m| m.id = "i".repeat(257)), Err(OrgError::Malformed));
    assert_eq!(ok(&|m| m.credentials[0].label = "l".repeat(256)), Ok(()));
    assert_eq!(
        ok(&|m| m.credentials[0].label = "l".repeat(257)),
        Err(OrgError::Malformed)
    );
}

#[test]
fn device_key_must_be_sec1_point() {
    let o = key(RP_CLI);
    let with_key = |k: String| {
        let mut m = member("o", Role::Owner, &[&o]);
        m.device_keys = vec![k];
        state(vec![m], 1).validate()
    };
    assert_eq!(with_key(dk("o")), Ok(()));
    assert_eq!(with_key("not-a-key".into()), Err(OrgError::Malformed));
    assert_eq!(
        with_key(URL_SAFE_NO_PAD.encode([4u8; 64])),
        Err(OrgError::Malformed)
    );
    let mut b = vec![7u8; 65];
    b[0] = 0x02;
    assert_eq!(
        with_key(URL_SAFE_NO_PAD.encode(b)),
        Err(OrgError::Malformed)
    );
}

#[test]
fn root_changing_policy_body_is_kind() {
    let org = org();
    let mut s = org.head.statement.state.clone();
    s.policy_sha256 = Some("sha256:pol".into());
    let st = next(&org.head, Kind::Root, s);
    // Even all the owners and admins signing cannot do it through a root.
    assert_eq!(
        verify_next(
            &org.head,
            &sign(st, &[("o1", &org.o1), ("a1", &org.a1)]),
            NOW
        ),
        Err(OrgError::Kind)
    );
}

#[test]
fn rp_app_is_the_touch_app_rp() {
    assert_eq!(RP_APP, "app.saiife.local");
}

#[test]
fn check_loaded_head() {
    let org = org();
    assert_eq!(org.head.check_loaded(), Ok(()));
    // A wrong hash.
    let mut h = org.head.clone();
    h.hash = "sha256:00".into();
    assert_eq!(h.check_loaded(), Err(OrgError::Malformed));
    // A credential carrying app_attest.
    let mut h = org.head.clone();
    h.statement.state.members[0].credentials[0].app_attest = Some(strongbox());
    h.hash = h.statement.hash();
    assert_eq!(h.check_loaded(), Err(OrgError::Malformed));
}
