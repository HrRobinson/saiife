//! The iPhone touch key's App Attest vectors: objects under a test root,
//! each with what the machine must conclude. Frozen: verified, never
//! regenerated and compared.

use saiife_touch::{AppKeyAttestation, KeySecurity};
use saiife_wire::apple_attest::{
    app_id_hash, apple_client_data_hash, verify_apple_attest, AppleTrust, APPLE_ROOT_PIN,
    APP_KEY_APPLE_ATTEST_DOMAIN,
};
use saiife_wire::attest::spki_sha256;
use saiife_wire::b64;
use serde_json::Value;

const VECTOR: &str = include_str!("vectors/app-key-apple-attest-v1.json");

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("{k}"))
}

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len() / 2)
        .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn trust(v: &Value) -> AppleTrust {
    let root = b64::dec(s(v, "test_root")).unwrap();
    let pin = spki_sha256(&root).unwrap();
    assert_ne!(pin, APPLE_ROOT_PIN);
    AppleTrust {
        anchors: vec![root],
        pins: vec![pin],
        app_ids: vec![app_id_hash(s(v, "app_id"))],
        allow_develop: false,
        now: v["now"].as_i64().unwrap(),
    }
}

#[test]
fn app_key_apple_attest_binding_vector() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    assert_eq!(
        s(&v, "domain").as_bytes(),
        APP_KEY_APPLE_ATTEST_DOMAIN,
        "domain"
    );
    let b = &v["binding"];
    let dev: [u8; 65] = unhex(s(b, "device_pub_hex")).try_into().unwrap();
    let touch: [u8; 65] = unhex(s(b, "touch_pub_hex")).try_into().unwrap();
    assert_eq!(
        b64::hex(&apple_client_data_hash(s(b, "pair_id"), &dev, &touch)),
        s(b, "client_data_hash_hex")
    );
}

#[test]
fn app_key_apple_attest_vectors() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let pair_id = s(&v, "pair_id");
    let dev = b64::dec_n::<65>(s(&v, "device_pub")).unwrap();
    let touch = b64::dec_n::<65>(s(&v, "touch_pub")).unwrap();
    let h = apple_client_data_hash(pair_id, &dev, &touch);
    assert_eq!(s(&v, "client_data_hash_hex"), b64::hex(&h));
    let tr = trust(&v);
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for c in cases {
        let name = s(c, "name");
        let key_id = b64::dec(s(c, "key_id")).unwrap();
        let object = b64::dec(s(c, "object")).unwrap();
        let got = verify_apple_attest(&key_id, &object, &h, &tr).map(|x| x.attestation);
        if c["want"].is_null() {
            assert!(got.is_err(), "{name}: {got:?}");
            continue;
        }
        let want: AppKeyAttestation = serde_json::from_value(c["want"].clone()).unwrap();
        assert_eq!(got, Ok(want), "{name}");
        // Another pairing, device key or touch key never verifies.
        let mut other_dev = dev;
        other_dev[64] ^= 1;
        let mut other_touch = touch;
        other_touch[64] ^= 1;
        for (why, hh) in [
            (
                "pair_id",
                apple_client_data_hash("AQIDBAUGBwk", &dev, &touch),
            ),
            (
                "device_pub",
                apple_client_data_hash(pair_id, &other_dev, &touch),
            ),
            (
                "touch_pub",
                apple_client_data_hash(pair_id, &dev, &other_touch),
            ),
        ] {
            assert!(
                verify_apple_attest(&key_id, &object, &hh, &tr).is_err(),
                "{name}: other {why}"
            );
        }
        // Another key id, no known App ID, the Apple root only: not attested.
        let mut k = key_id.clone();
        k[0] ^= 1;
        assert!(verify_apple_attest(&k, &object, &h, &tr).is_err(), "{name}");
        let mut t = tr.clone();
        t.app_ids.clear();
        assert!(
            verify_apple_attest(&key_id, &object, &h, &t).is_err(),
            "{name}"
        );
        let mut t = tr.clone();
        t.pins = vec![APPLE_ROOT_PIN];
        assert!(
            verify_apple_attest(&key_id, &object, &h, &t).is_err(),
            "{name}"
        );
    }
    let good = cases.iter().find(|c| c["name"] == "good").unwrap();
    let a: AppKeyAttestation = serde_json::from_value(good["want"].clone()).unwrap();
    assert_eq!(a.security, KeySecurity::SecureEnclave);
    assert!(a.uv_bound());
}

#[test]
fn app_key_apple_attest_vector_file_is_ascii() {
    assert!(VECTOR.is_ascii());
}
