//! `rules-ack-v1.json` (link -> hub `rules_ack`, contract 2026-12-09
//! section 2.4), a byte copy of saiife-hub
//! `backend/tests/relay/vectors/rules-ack-v1.json`; and the link messages.

use saiife_wire::b64;
use saiife_wire::events::EVENTS_DOMAIN_V2;
use saiife_wire::rules::{
    ack_text, draft_text, drafts_text, parse_hub_rules, rules_ack_msg, submit_text, want_text,
    DraftInfo, HubRules, RULES_ACK_DOMAIN,
};
use saiife_wire::seal::{
    HUB_CLAIM_DOMAIN, HUB_HELLO_DOMAIN, HUB_RELEASE_DOMAIN, MACHINE_HELLO_DOMAIN,
};
use saiife_wire::sig::{verify_p256_domain, SIG_DOMAIN};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const FILE: &[u8] = include_bytes!("vectors/rules-ack-v1.json");
const CHAIN: &str = "sha256:04f3ae690c2e8a785d1c789fd3f95d216eb7d67ecbf5cea8f19f2550ba41a52c";
const ORG: &str = "acct_0123456789abcdef0123456789abcdef";
const UUID: &str = "0b6f8a2e-1c3d-4e5f-8a9b-0c1d2e3f4a5b";

fn vector() -> Value {
    serde_json::from_slice(FILE).unwrap()
}

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap().to_string()
}

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len() / 2)
        .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn msg_of_vector() -> Vec<u8> {
    let v = vector();
    rules_ack_msg(
        &unhex(&s(&v, "nonce_hex")),
        &s(&v, "machine_id"),
        &s(&v, "chain"),
        v["seq"].as_u64().unwrap(),
        &s(&v, "outcome"),
        u32::try_from(v["pending_loosen"].as_u64().unwrap()).unwrap(),
        v["reason"].as_str(),
    )
    .unwrap()
}

#[test]
fn vector_file_is_pinned() {
    assert_eq!(
        b64::hex(&Sha256::digest(FILE)),
        "6993ce2634ed6a6e2461d83701a44bab70684efefafc0f1622e7b40750549945"
    );
    assert_eq!(RULES_ACK_DOMAIN, s(&vector(), "domain").as_bytes());
}

#[test]
fn rules_ack_msg_matches_vector() {
    assert_eq!(b64::hex(&msg_of_vector()), s(&vector(), "msg_hex"));
}

#[test]
fn rules_ack_msg_refuses_what_the_hub_would() {
    let id = "925c4c8aa0bc5b1004d445d7ca547ec1";
    let ok = |o, p, r| rules_ack_msg(&[0; 32], id, CHAIN, 1, o, p, r).is_ok();
    assert!(ok("applied", 0, None));
    assert!(!ok("applied", 1, None));
    assert!(!ok("applied", 0, Some("internal")));
    assert!(ok("partial", 1, None));
    assert!(!ok("partial", 0, None));
    assert!(ok("rejected", 0, Some("compile_failed")));
    assert!(!ok("rejected", 0, None));
    assert!(!ok("rejected", 0, Some("nope")));
    assert!(!ok("rejected", 1, Some("internal")));
    assert!(ok("too_old", 0, Some("min_saiife")));
    assert!(!ok("too_old", 0, Some("internal")));
    assert!(!ok("bogus", 0, None));
    assert!(ok("partial", 10_000, None));
    assert!(!ok("partial", 10_001, None));
    assert!(rules_ack_msg(&[0; 256], id, CHAIN, 1, "applied", 0, None).is_err());
    assert!(rules_ack_msg(&[0; 32], "short", CHAIN, 1, "applied", 0, None).is_err());
    assert!(rules_ack_msg(&[0; 32], id, "sha256:zz", 1, "applied", 0, None).is_err());
}

#[test]
fn vector_signature_verifies_under_its_domain_only() {
    let v = vector();
    let pk: [u8; 65] = b64::dec_n(&s(&v, "pub_b64u")).unwrap();
    let sig: [u8; 64] = b64::dec_n(&s(&v, "sig_b64u")).unwrap();
    let msg = msg_of_vector();
    assert!(verify_p256_domain(&pk, RULES_ACK_DOMAIN, &msg, &sig));
    for other in [
        EVENTS_DOMAIN_V2,
        HUB_CLAIM_DOMAIN,
        HUB_RELEASE_DOMAIN,
        HUB_HELLO_DOMAIN,
        MACHINE_HELLO_DOMAIN,
        SIG_DOMAIN,
    ] {
        assert!(!verify_p256_domain(&pk, other, &msg, &sig));
    }
}

fn parse_val(v: &Value) -> Option<HubRules> {
    parse_hub_rules(&v.to_string())
}

#[test]
fn builders_write_the_exact_texts() {
    assert_eq!(
        want_text(None, None).unwrap(),
        r#"{"chain":null,"have":null,"t":"rules_want"}"#
    );
    assert_eq!(
        want_text(Some(CHAIN), Some(7)).unwrap(),
        format!(r#"{{"chain":"{CHAIN}","have":7,"t":"rules_want"}}"#)
    );
    assert!(want_text(Some(CHAIN), None).is_err());
    assert!(want_text(None, Some(1)).is_err());
    assert!(want_text(Some("sha256:x"), Some(1)).is_err());
    let sig = b64::enc(&[5u8; 64]);
    assert_eq!(
        ack_text(CHAIN, 12, "partial", 2, None, &sig).unwrap(),
        format!(
            r#"{{"chain":"{CHAIN}","outcome":"partial","pending_loosen":2,"reason":null,"seq":12,"sig":"{sig}","t":"rules_ack"}}"#
        )
    );
    assert!(ack_text(CHAIN, 12, "partial", 0, None, &sig).is_err());
    assert!(ack_text(CHAIN, 12, "applied", 0, None, &b64::enc(&[5u8; 63])).is_err());
    assert_eq!(drafts_text(), r#"{"t":"rules_drafts"}"#);
    assert_eq!(
        draft_text(UUID).unwrap(),
        format!(r#"{{"id":"{UUID}","t":"rules_draft"}}"#)
    );
    assert!(draft_text("nope").is_err());
    assert_eq!(
        submit_text(b"st", Some(b"bu"), CHAIN, Some(UUID)).unwrap(),
        format!(
            r#"{{"bundle":"{}","draft":"{UUID}","hash":"{CHAIN}","statement":"{}","t":"rules_submit"}}"#,
            b64::enc(b"bu"),
            b64::enc(b"st")
        )
    );
    assert_eq!(
        submit_text(b"st", None, CHAIN, None).unwrap(),
        format!(
            r#"{{"bundle":null,"draft":null,"hash":"{CHAIN}","statement":"{}","t":"rules_submit"}}"#,
            b64::enc(b"st")
        )
    );
    assert!(submit_text(b"", None, CHAIN, None).is_err());
    assert!(submit_text(b"st", None, "x", None).is_err());
    assert!(submit_text(b"st", None, CHAIN, Some("x")).is_err());
}

fn rules_msg() -> Value {
    json!({"t":"rules","org":ORG,"chain":CHAIN,"head":1,
        "statements":[b64::enc(b"a"), b64::enc(b"b")],
        "bundles":[b64::enc(b"x"), null],
        "refused":[null,"pro_required"]})
}

#[test]
fn parses_each_contract_example() {
    assert_eq!(
        parse_val(&rules_msg()),
        Some(HubRules::Rules {
            org: ORG.into(),
            chain: Some(CHAIN.into()),
            head: Some(1),
            items: vec![
                (b"a".to_vec(), Some(b"x".to_vec()), None),
                (b"b".to_vec(), None, Some("pro_required".into())),
            ],
        })
    );
    let empty = json!({"t":"rules","org":ORG,"chain":null,"head":null,
        "statements":[],"bundles":[],"refused":[]});
    assert!(matches!(
        parse_val(&empty),
        Some(HubRules::Rules {
            chain: None,
            head: None,
            ..
        })
    ));
    assert_eq!(
        parse_val(&json!({"t":"rules_ack_ok","chain":CHAIN,"seq":12})),
        Some(HubRules::AckOk {
            chain: CHAIN.into(),
            seq: 12
        })
    );
    let d =
        json!({"id":UUID,"base_seq":11,"short_code":"a1b2c3","created_at":1765280000,"size":1234});
    assert_eq!(
        parse_val(&json!({"t":"rules_drafts","chain":CHAIN,"drafts":[d]})),
        Some(HubRules::Drafts {
            chain: Some(CHAIN.into()),
            drafts: vec![DraftInfo {
                id: UUID.into(),
                base_seq: 11,
                short_code: "a1b2c3".into(),
                created_at: 1765280000,
                size: 1234
            }]
        })
    );
    assert!(matches!(
        parse_val(&json!({"t":"rules_drafts","chain":null,"drafts":[]})),
        Some(HubRules::Drafts { chain: None, .. })
    ));
    assert_eq!(
        parse_val(
            &json!({"t":"rules_draft","id":UUID,"base_seq":11,"short_code":"a1b2c3",
            "bundle":b64::enc(b"bundle")})
        ),
        Some(HubRules::Draft {
            id: UUID.into(),
            base_seq: 11,
            short_code: "a1b2c3".into(),
            bundle: b"bundle".to_vec()
        })
    );
    assert_eq!(
        parse_val(
            &json!({"t":"rules_submitted","chain":CHAIN,"seq":13,"hash":CHAIN,"refused":"bundle_invalid"})
        ),
        Some(HubRules::Submitted {
            chain: CHAIN.into(),
            seq: 13,
            hash: CHAIN.into(),
            refused: Some("bundle_invalid".into())
        })
    );
    assert_eq!(
        parse_val(&json!({"t":"rules_refused","op":"submit","reason":"stale","head":12})),
        Some(HubRules::Refused {
            op: "submit".into(),
            reason: "stale".into(),
            head: Some(12)
        })
    );
    assert!(matches!(
        parse_val(&json!({"t":"rules_refused","op":"want","reason":"not_owner","head":null})),
        Some(HubRules::Refused { head: None, .. })
    ));
}

#[test]
fn refuses_what_is_not_a_contract_shape() {
    // Extra and missing keys.
    let mut m = rules_msg();
    m["extra"] = json!(1);
    assert_eq!(parse_val(&m), None);
    let mut m = rules_msg();
    m.as_object_mut().unwrap().remove("refused");
    assert_eq!(parse_val(&m), None);
    // Float integers, negative, bool.
    for bad in [json!(1.0), json!(-1), json!(true), json!("1")] {
        let mut m = rules_msg();
        m["head"] = bad.clone();
        assert_eq!(parse_val(&m), None, "{bad}");
        let m = json!({"t":"rules_ack_ok","chain":CHAIN,"seq":bad});
        assert_eq!(parse_val(&m), None, "{bad}");
    }
    // Bad b64u: padding, standard alphabet, non-string.
    for bad in [json!("YQ=="), json!("a+b/"), json!(5)] {
        let mut m = rules_msg();
        m["statements"][0] = bad.clone();
        assert_eq!(parse_val(&m), None, "{bad}");
    }
    // Lengths differ.
    let mut m = rules_msg();
    m["bundles"] = json!([null]);
    assert_eq!(parse_val(&m), None);
    // Chain null but head set, statements without a chain.
    let mut m = rules_msg();
    m["chain"] = Value::Null;
    assert_eq!(parse_val(&m), None);
    // Bad org, unknown refusal, bad chain.
    let mut m = rules_msg();
    m["org"] = json!("acct_XYZ");
    assert_eq!(parse_val(&m), None);
    let mut m = rules_msg();
    m["refused"][1] = json!("whatever");
    assert_eq!(parse_val(&m), None);
    let mut m = rules_msg();
    m["chain"] = json!("sha256:abc");
    assert_eq!(parse_val(&m), None);
    // 64 statements pass, 65 do not.
    let many = |n: usize| {
        json!({"t":"rules","org":ORG,"chain":CHAIN,"head":n,
            "statements":vec![b64::enc(b"a"); n],
            "bundles":vec![Value::Null; n],
            "refused":vec![Value::Null; n]})
    };
    assert!(parse_val(&many(64)).is_some());
    assert_eq!(parse_val(&many(65)), None);
    // Refusals: unknown reason, unknown op, content refusal in a refusal.
    for (op, reason) in [("submit", "pro_required"), ("nope", "stale"), ("want", "x")] {
        assert_eq!(
            parse_val(&json!({"t":"rules_refused","op":op,"reason":reason,"head":null})),
            None
        );
    }
    assert_eq!(
        parse_val(
            &json!({"t":"rules_submitted","chain":CHAIN,"seq":1,"hash":CHAIN,"refused":"stale"})
        ),
        None
    );
    // Draft items: extra key, bad uuid, bad short code; more than 20.
    let d = json!({"id":UUID,"base_seq":1,"short_code":"a1b2c3","created_at":1,"size":1});
    let mut bad = d.clone();
    bad["x"] = json!(1);
    assert_eq!(
        parse_val(&json!({"t":"rules_drafts","chain":null,"drafts":[bad]})),
        None
    );
    let mut bad = d.clone();
    bad["id"] = json!("not-a-uuid");
    assert_eq!(
        parse_val(&json!({"t":"rules_drafts","chain":null,"drafts":[bad]})),
        None
    );
    let mut bad = d.clone();
    bad["short_code"] = json!("A1B2C3");
    assert_eq!(
        parse_val(&json!({"t":"rules_drafts","chain":null,"drafts":[bad]})),
        None
    );
    assert!(
        parse_val(&json!({"t":"rules_drafts","chain":null,"drafts":vec![d.clone(); 20]})).is_some()
    );
    assert_eq!(
        parse_val(&json!({"t":"rules_drafts","chain":null,"drafts":vec![d; 21]})),
        None
    );
    // Not JSON, not an object, another family.
    for t in ["", "[]", "null", "{\"t\":\"events_ok\"}", "{\"t\":5}", "{}"] {
        assert_eq!(parse_hub_rules(t), None, "{t}");
    }
}
