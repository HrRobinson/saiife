//! Apple's published App Attest sample object: a real attestation that must
//! verify to the pinned Apple App Attestation Root CA at its recorded date.

use saiife_touch::KeySecurity;
use saiife_wire::apple_attest::{
    app_id_hash, verify_apple_attest, AppleTrust, APPLE_ROOT_DER, APPLE_ROOT_PIN,
};
use saiife_wire::b64;
use serde_json::Value;

const VECTOR: &str = include_str!("vectors/apple-sample-appattest.json");

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("{k}"))
}

fn apple(v: &Value, now: i64) -> AppleTrust {
    AppleTrust {
        anchors: vec![APPLE_ROOT_DER.to_vec()],
        pins: vec![APPLE_ROOT_PIN],
        app_ids: vec![app_id_hash(s(v, "app_id"))],
        allow_develop: false,
        now,
    }
}

#[test]
fn apple_sample_verifies_to_the_apple_root() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let key_id = b64::dec(s(&v, "key_id")).unwrap();
    let object = b64::dec(s(&v, "object")).unwrap();
    let cdh = s(&v, "client_data_hash_ascii").as_bytes();
    let now = v["now"].as_i64().unwrap();
    let got = verify_apple_attest(&key_id, &object, cdh, &apple(&v, now)).unwrap();
    assert_eq!(got.attestation.security, KeySecurity::SecureEnclave);
    assert!(got.attestation.uv_bound());
    assert!(!got.develop);
    assert_eq!(
        got.validation_category,
        Some(v["validation_category"].as_u64().unwrap() as u32)
    );
    assert_eq!(got.bundle_version.as_deref(), Some(s(&v, "bundle_version")));
}

#[test]
fn apple_sample_fails_when_anything_differs() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let key_id = b64::dec(s(&v, "key_id")).unwrap();
    let object = b64::dec(s(&v, "object")).unwrap();
    let cdh = s(&v, "client_data_hash_ascii").as_bytes();
    let now = v["now"].as_i64().unwrap();
    let check = |k: &[u8], o: &[u8], c: &[u8], t: &AppleTrust| verify_apple_attest(k, o, c, t);

    // The leaf has expired.
    let later = v["leaf_expired_at"].as_i64().unwrap();
    assert!(check(&key_id, &object, cdh, &apple(&v, later)).is_err());
    // Another app.
    let mut t = apple(&v, now);
    t.app_ids = vec![app_id_hash("1234567890.com.example.other")];
    assert!(check(&key_id, &object, cdh, &t).is_err());
    // No app known.
    t.app_ids.clear();
    assert!(check(&key_id, &object, cdh, &t).is_err());
    // Another challenge.
    assert!(check(
        &key_id,
        &object,
        b"example_server_challengf",
        &apple(&v, now)
    )
    .is_err());
    // Another key id.
    let mut k = key_id.clone();
    k[0] ^= 1;
    assert!(check(&k, &object, cdh, &apple(&v, now)).is_err());
    // Not the Apple root.
    let mut t = apple(&v, now);
    t.pins = vec![[0; 32]];
    assert!(check(&key_id, &object, cdh, &t).is_err());
    // A flipped byte in the authData (its last byte, in the extensions).
    let ad = object
        .windows(8)
        .position(|w| w == b"authData")
        .expect("authData");
    let mut o = object.clone();
    let last = o.len() - 1;
    assert!(last > ad);
    o[last] ^= 1;
    assert!(check(&key_id, &o, cdh, &apple(&v, now)).is_err());
}
