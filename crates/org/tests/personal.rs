//! Personal chain helpers: what they build passes the unchanged verifier.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use saiife_org::personal::{genesis, next_policy};
use saiife_org::verify::{verify_genesis, verify_next, MAX_VALIDITY, RP_CLI};
use saiife_org::{Kind, OrgSig, SignedStatement, Statement};
use saiife_touch::soft::SoftAuthenticator;

const NOW: u64 = 1_800_000_000;

fn sign(st: Statement, soft: &SoftAuthenticator) -> SignedStatement {
    let ch = st.challenge().unwrap();
    SignedStatement {
        statement: st,
        sigs: vec![OrgSig::Touch {
            member: "owner".into(),
            assertion: soft.assert_ctap(RP_CLI, &ch),
        }],
    }
}

fn rpub() -> String {
    let mut b = vec![7u8; 65];
    b[0] = 0x04;
    URL_SAFE_NO_PAD.encode(b)
}

const ORG: &str = "acct_0123456789abcdef0123456789abcdef";

#[test]
fn genesis_shape() {
    let soft = SoftAuthenticator::new_es256();
    let g = genesis(ORG, soft.credential(RP_CLI, 0, "k"), rpub(), NOW);
    assert_eq!((g.seq, g.prev.as_str(), g.kind), (0, "", Kind::Root));
    assert_eq!(g.org, ORG);
    assert_eq!((g.issued_at, g.valid_from), (NOW, NOW));
    assert_eq!(g.valid_until, NOW + MAX_VALIDITY);
    assert_eq!(g.state.members.len(), 1);
    assert_eq!(g.state.members[0].id, "owner");
    assert_eq!(g.state.members[0].name, "Owner");
    assert_eq!((g.state.root_threshold, g.state.policy_threshold), (1, 1));
    assert_eq!(g.state.policy_sha256, None);
}

#[test]
fn genesis_verifies() {
    let soft = SoftAuthenticator::new_es256();
    let g = genesis(ORG, soft.credential(RP_CLI, 0, "k"), rpub(), NOW);
    let head = verify_genesis(&sign(g.clone(), &soft), NOW).unwrap();
    assert_eq!(head.hash, g.hash());
}

#[test]
fn next_policy_verifies() {
    let soft = SoftAuthenticator::new_es256();
    let g = genesis(ORG, soft.credential(RP_CLI, 0, "k"), rpub(), NOW);
    let head = verify_genesis(&sign(g, &soft), NOW).unwrap();
    let sha = format!("sha256:{}", "ab".repeat(32));
    let later = NOW + 3600;
    let n = next_policy(&head.statement, Some(sha.clone()), later);
    assert_eq!((n.seq, n.kind), (1, Kind::Policy));
    assert_eq!(n.prev, head.hash);
    assert_eq!(n.state.policy_sha256.as_deref(), Some(sha.as_str()));
    assert_eq!(n.state.members, head.statement.state.members);
    assert_eq!((n.issued_at, n.valid_from), (later, later));
    assert_eq!(n.valid_until, later + MAX_VALIDITY);
    let h1 = verify_next(&head, &sign(n, &soft), later).unwrap();
    assert_eq!(h1.statement.seq, 1);

    // Removing every rule is a policy statement too.
    let n2 = next_policy(&h1.statement, None, later + 1);
    let h2 = verify_next(&h1, &sign(n2, &soft), later + 1).unwrap();
    assert_eq!(h2.statement.state.policy_sha256, None);
}
