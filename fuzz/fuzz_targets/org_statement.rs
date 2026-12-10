#![no_main]
use libfuzzer_sys::fuzz_target;
use saiife_org::recovery::Chain;
use saiife_org::verify::{verify_next, Head};
use saiife_org::{Kind, Member, OrgState, Role, SignedStatement, Statement};
use saiife_touch::{CoseKey, Credential};

/// A fixed genesis head, built without a signature (the fields are public).
fn genesis() -> Head {
    let owner = Member {
        id: "owner".into(),
        name: "owner".into(),
        role: Role::Owner,
        credentials: vec![Credential {
            id: vec![1],
            public_key: CoseKey::Ed25519 { x: [1; 32] },
            kind: "fido2".into(),
            rp_id: "org.saiife.local".into(),
            origins: vec![],
            label: "k".into(),
            owner_uid: 0,
            owner_sid: None,
            sign_count: 0,
            created: "2026-12-03".into(),
            aaguid: "00".into(),
            app_attest: None,
        }],
        device_keys: vec![],
    };
    let statement = Statement {
        org: "fuzz".into(),
        seq: 0,
        prev: String::new(),
        kind: Kind::Root,
        state: OrgState {
            root_threshold: 1,
            policy_threshold: 1,
            members: vec![owner],
            // base64url of 0x04 and 64 zero bytes: validate's shape.
            recovery_pub: "BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                .into(),
            policy_sha256: None,
            audit_key: None,
        },
        issued_at: 1_000,
        valid_from: 1_000,
        valid_until: 2_000,
    };
    let hash = statement.hash();
    Head {
        org_id: hash.clone(),
        renewed_at: statement.issued_at,
        statement,
        hash,
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(s) = serde_json::from_slice::<SignedStatement>(data) else {
        return;
    };
    let head = genesis();
    let _ = verify_next(&head, &s, 1_500);
    let mut chain = Chain::new(head);
    let _ = chain.apply(s, 1_500);
});
