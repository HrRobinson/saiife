//! `events-v1.json` (link -> hub `events`, contract 2026-12-09 section 1.1),
//! a byte copy of saiife-hub `backend/tests/relay/vectors/events-v1.json`.

use saiife_wire::b64;
use saiife_wire::events::{canonical_items, events_msg, validate_items, EVENTS_DOMAIN};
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
