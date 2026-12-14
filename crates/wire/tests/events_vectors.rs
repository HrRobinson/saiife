//! `events-v1.json` (link -> hub `events`, contract 2026-12-09 section 1.1),
//! a byte copy of saiife-hub `backend/tests/relay/vectors/events-v1.json`.

use saiife_wire::b64;
use saiife_wire::events::{
    canonical_items, events_msg, events_msg_v2, validate_items, EVENTS_DOMAIN, EVENTS_DOMAIN_V2,
};
use saiife_wire::seal::{
    HUB_CLAIM_DOMAIN, HUB_HELLO_DOMAIN, HUB_RELEASE_DOMAIN, MACHINE_HELLO_DOMAIN,
};
use saiife_wire::sig::{verify_p256_domain, SIG_DOMAIN};
use sha2::{Digest, Sha256};

const FILE: &[u8] = include_bytes!("vectors/events-v1.json");

fn vector() -> serde_json::Value {
    serde_json::from_slice(FILE).unwrap()
}

fn s(v: &serde_json::Value, k: &str) -> String {
    v[k].as_str().unwrap().to_string()
}

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len() / 2)
        .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

#[test]
fn vector_file_is_pinned() {
    assert_eq!(
        b64::hex(&Sha256::digest(FILE)),
        "1c58e1124855ee13c3c763b34d1041b9c26fa0850d52e8e9b86caec9c8953fdd"
    );
}

#[test]
fn canonical_items_match_vector() {
    let v = vector();
    let c = canonical_items(&v["items"]).unwrap();
    assert_eq!(c, s(&v, "canonical_items").as_bytes());
    assert_eq!(b64::hex(&Sha256::digest(&c)), s(&v, "items_sha256_hex"));
    assert_eq!(EVENTS_DOMAIN, s(&v, "domain").as_bytes());
}

#[test]
fn events_msg_matches_vector() {
    let v = vector();
    let c = canonical_items(&v["items"]).unwrap();
    let m = events_msg(
        &unhex(&s(&v, "nonce_hex")),
        &s(&v, "machine_id"),
        &c,
        v["from"].as_u64().unwrap(),
        v["to"].as_u64().unwrap(),
    )
    .unwrap();
    assert_eq!(b64::hex(&m), s(&v, "msg_hex"));
}

#[test]
fn events_msg_refuses_bad_inputs() {
    let id = "925c4c8aa0bc5b1004d445d7ca547ec1";
    assert!(events_msg(&[0; 32], id, b"[]", 5, 4).is_err());
    assert!(events_msg(&[0; 256], id, b"[]", 1, 2).is_err());
    assert!(events_msg(&[0; 32], "short", b"[]", 1, 2).is_err());
    assert!(events_msg(&[0; 32], &id.to_uppercase(), b"[]", 1, 2).is_err());
    assert!(events_msg(&[0; 32], id, b"[]", 2, 2).is_ok());
}

#[test]
fn vector_signature_verifies() {
    let v = vector();
    let pk: [u8; 65] = b64::dec_n(&s(&v, "pub_b64u")).unwrap();
    let sig: [u8; 64] = b64::dec_n(&s(&v, "sig_b64u")).unwrap();
    let msg = unhex(&s(&v, "msg_hex"));
    assert!(verify_p256_domain(&pk, EVENTS_DOMAIN, &msg, &sig));
    for other in [
        HUB_CLAIM_DOMAIN,
        HUB_RELEASE_DOMAIN,
        HUB_HELLO_DOMAIN,
        MACHINE_HELLO_DOMAIN,
        SIG_DOMAIN,
    ] {
        assert!(!verify_p256_domain(&pk, other, &msg, &sig));
    }
}

#[test]
fn vector_items_validate() {
    let v = vector();
    assert_eq!(validate_items(&v["items"], 1_765_280_100), Ok(()));
}

const FILE_V2: &[u8] = include_bytes!("vectors/events-v2.json");
const CLAIM_FILE: &[u8] = include_bytes!("vectors/claim-answer-v1.json");

fn vector_v2() -> serde_json::Value {
    serde_json::from_slice(FILE_V2).unwrap()
}

fn msg_v2(v: &serde_json::Value) -> Vec<u8> {
    let c = canonical_items(&v["items"]).unwrap();
    events_msg_v2(
        &unhex(&s(v, "nonce_hex")),
        &s(v, "machine_id"),
        &c,
        &s(v, "epoch"),
        v["n"].as_u64().unwrap(),
        &s(v, "claim"),
    )
    .unwrap()
}

#[test]
fn v2_vector_files_are_pinned() {
    assert_eq!(
        b64::hex(&Sha256::digest(FILE_V2)),
        "afda974c6af68f940b198243b94849d8c493de47a32e8cfd58d3364f76505003"
    );
    assert_eq!(
        b64::hex(&Sha256::digest(CLAIM_FILE)),
        "0d4497ef5b483b68372aaa2dda312850274acf3dde9ee4b4aa039f9bdfc45db0"
    );
}

#[test]
fn events_v2_vector() {
    let v = vector_v2();
    let c = canonical_items(&v["items"]).unwrap();
    assert_eq!(c, s(&v, "canonical_items").as_bytes());
    assert_eq!(b64::hex(&Sha256::digest(&c)), s(&v, "items_sha256_hex"));
    assert_eq!(EVENTS_DOMAIN_V2, s(&v, "domain").as_bytes());
    assert_eq!(validate_items(&v["items"], 1_765_280_100), Ok(()));

    let m = msg_v2(&v);
    assert_eq!(b64::hex(&m), s(&v, "msg_hex"));

    let pk: [u8; 65] = b64::dec_n(&s(&v, "pub_b64u")).unwrap();
    let sig: [u8; 64] = b64::dec_n(&s(&v, "sig_b64u")).unwrap();
    assert!(verify_p256_domain(&pk, EVENTS_DOMAIN_V2, &m, &sig));
    for other in [
        EVENTS_DOMAIN,
        HUB_CLAIM_DOMAIN,
        HUB_RELEASE_DOMAIN,
        HUB_HELLO_DOMAIN,
        MACHINE_HELLO_DOMAIN,
        SIG_DOMAIN,
    ] {
        assert!(!verify_p256_domain(&pk, other, &m, &sig));
    }

    // The message text: fixed key order, items as the vector gives them.
    let items = serde_json::to_string(&v["items"]).unwrap();
    let text = format!(
        "{{\"t\":\"events\",\"v\":2,\"claim\":\"{}\",\"epoch\":\"{}\",\"n\":{},\"items\":{},\"sig\":\"{}\"}}",
        s(&v, "claim"),
        s(&v, "epoch"),
        v["n"],
        items,
        s(&v, "sig_b64u")
    );
    let got: serde_json::Value = serde_json::from_str(&s(&v, "text")).unwrap();
    let want: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(got, want);
    let keys: Vec<&String> = got.as_object().unwrap().keys().collect();
    assert_eq!(keys.len(), 7);
    assert!(s(&v, "text").starts_with(&text[..text.find("\"items\"").unwrap()]));
    assert!(s(&v, "text").ends_with(&text[text.find("],\"sig\"").unwrap()..]));
    assert!(s(&v, "text").len() <= 65_536);
    assert_eq!(
        s(&v, "events_ok"),
        format!(
            "{{\"t\":\"events_ok\",\"v\":2,\"epoch\":\"{}\",\"n\":{}}}",
            s(&v, "epoch"),
            v["n"]
        )
    );
}

#[test]
fn events_msg_v2_refuses_bad_inputs() {
    let id = "925c4c8aa0bc5b1004d445d7ca547ec1";
    let ep = "00112233aabbccdd";
    let cl = "0123456789abcdef0123456789abcdef";
    let max = (1u64 << 53) - 1;
    assert!(events_msg_v2(&[0; 32], id, b"[]", ep, 1, cl).is_ok());
    assert!(events_msg_v2(&[0; 32], id, b"[]", ep, max, cl).is_ok());
    assert!(events_msg_v2(&[0; 32], id, b"[]", ep, 0, cl).is_err());
    assert!(events_msg_v2(&[0; 32], id, b"[]", ep, max + 1, cl).is_err());
    assert!(events_msg_v2(&[0; 256], id, b"[]", ep, 1, cl).is_err());
    assert!(events_msg_v2(&[0; 32], "short", b"[]", ep, 1, cl).is_err());
    assert!(events_msg_v2(&[0; 32], &id.to_uppercase(), b"[]", ep, 1, cl).is_err());
    assert!(events_msg_v2(&[0; 32], id, b"[]", "00112233AABBCCDD", 1, cl).is_err());
    assert!(events_msg_v2(&[0; 32], id, b"[]", "0011", 1, cl).is_err());
    assert!(events_msg_v2(&[0; 32], id, b"[]", ep, 1, "0123").is_err());
    assert!(events_msg_v2(&[0; 32], id, b"[]", ep, 1, &cl.to_uppercase()).is_err());
}

#[test]
fn claim_answer_vector() {
    let v: serde_json::Value = serde_json::from_slice(CLAIM_FILE).unwrap();
    assert!(saiife_wire::events::is_claim_id(&s(&v, "claim")));
    let ok: serde_json::Value = serde_json::from_str(&s(&v, "claim_ok")).unwrap();
    let refused: serde_json::Value = serde_json::from_str(&s(&v, "claim_refused")).unwrap();
    let keys = |m: &serde_json::Value| {
        let mut k: Vec<String> = m.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    assert_eq!(
        keys(&ok),
        ["claim", "device_id", "pair_id", "pair_session", "t"]
    );
    assert_eq!(
        keys(&refused),
        ["device_id", "pair_id", "pair_session", "t"]
    );
    assert_eq!(ok["t"], "claim_ok");
    assert_eq!(refused["t"], "claim_refused");
    for k in ["pair_session", "pair_id", "device_id"] {
        assert_eq!(ok[k], v[k]);
        assert_eq!(refused[k], v[k]);
    }
    assert_eq!(ok["claim"], v["claim"]);
}
