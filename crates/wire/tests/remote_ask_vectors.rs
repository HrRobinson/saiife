//! The remote ask vectors (owner decision 2026-12-04): a plain `ask`
//! connector request approved from the app or the browser binds touch class
//! `ask`, which needs user verification. Every value is deterministic and
//! recomputed here; the hub e2e and saiife-mobile check the same file.

use saiife_touch::{challenge, short_code, SignedAction, TouchClass};
use saiife_wire::b64;
use serde_json::Value;
use sha2::{Digest, Sha256};

const VECTOR: &str = include_str!("vectors/remote-ask-v1.json");

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or_else(|| panic!("{k}")).to_string()
}

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len() / 2)
        .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn record(a: &Value) -> saiife_touch::ActionRecord {
    saiife_touch::ActionRecord {
        instance_id: unhex(&s(a, "instance_id")).try_into().unwrap(),
        request_id: s(a, "request_id").parse().unwrap(),
        class: TouchClass::from_name(&s(a, "class")).unwrap(),
        summary: s(a, "summary"),
        fields: a["fields"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
            .collect(),
        nonce: unhex(&s(a, "nonce")).try_into().unwrap(),
        expires_at: a["expires_at"].as_u64().unwrap(),
    }
}

#[test]
fn ask_class_vector() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let c = &v["class"];
    let class = TouchClass::from_name(&s(c, "name")).unwrap();
    assert_eq!(class, TouchClass::Ask);
    assert_eq!(c["needs_uv"], class.needs_uv());
    assert!(class.needs_uv());
}

#[test]
fn ask_approval_vector() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let t = &v["approval_ask"];
    let rec = record(&t["action"]);
    assert_eq!(rec.class, TouchClass::Ask);
    assert_eq!(s(t, "canonical"), rec.canonical_action());
    assert!(s(t, "canonical").starts_with("{\"class\":\"ask\","));
    assert_eq!(
        serde_json::from_value::<SignedAction>(t["signed_action"].clone()).unwrap(),
        rec.signed_action()
    );
    assert_eq!(s(t, "preimage_hex"), b64::hex(&rec.preimage()));
    let ch = challenge(&rec);
    assert_eq!(s(t, "challenge_hex"), b64::hex(&ch));
    assert_eq!(s(t, "short_code"), short_code(&ch));
    assert_eq!(t["app_signable"], rec.signable());
    assert!(rec.signable());
    let f = &rec.fields;
    assert_eq!(f["shown"], "all");
    let sha: [u8; 32] = Sha256::digest(f["body"].as_bytes()).into();
    assert_eq!(f["body_sha256"], b64::hex(&sha));
    assert_eq!(rec.expires_at, 1_800_000_000);
}

#[test]
fn remote_ask_vector_file_is_ascii() {
    assert!(VECTOR
        .chars()
        .all(|c| c == '\n' || (' '..='~').contains(&c)));
}
