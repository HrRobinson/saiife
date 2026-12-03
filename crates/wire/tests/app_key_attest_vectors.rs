//! The app touch key's attestation vectors (M3): test chains under a test
//! root, each with what the machine must conclude. Every key is a random test
//! key; the frozen certificates are verified, never regenerated and compared.

use saiife_touch::{AppKeyAttestation, KeySecurity};
use saiife_wire::attest::{attestation_challenge, verify_chain, GOOGLE_ROOTS};
use saiife_wire::b64;
use serde_json::Value;

const VECTOR: &str = include_str!("vectors/app-key-attest-v1.json");

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("{k}"))
}

fn unhex32(h: &str) -> [u8; 32] {
    let v: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    v.try_into().unwrap()
}

#[test]
fn app_key_attest_vectors() {
    let v: Value = serde_json::from_str(VECTOR).unwrap();
    let dev = b64::dec_n::<65>(s(&v, "device_pub")).unwrap();
    let ch = attestation_challenge(s(&v, "pair_id"), &dev);
    assert_eq!(s(&v, "challenge_hex"), b64::hex(&ch));
    let kp = b64::dec_n::<65>(s(&v, "key_pub")).unwrap();
    let test_root = unhex32(s(&v, "test_root_spki_sha256"));
    assert!(!GOOGLE_ROOTS.contains(&test_root));
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 6);
    for c in cases {
        let name = s(c, "name");
        let chain: Vec<Vec<u8>> = c["chain"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| b64::dec(x.as_str().unwrap()).unwrap())
            .collect();
        let roots: Vec<[u8; 32]> = match s(c, "roots") {
            "test" => vec![test_root],
            "google" => GOOGLE_ROOTS.to_vec(),
            r => panic!("{name}: roots {r}"),
        };
        let got = verify_chain(&chain, &ch, &kp, &roots);
        if c["want"].is_null() {
            assert!(got.is_err(), "{name}: {got:?}");
        } else {
            let want: AppKeyAttestation = serde_json::from_value(c["want"].clone()).unwrap();
            assert_eq!(got, Ok(want), "{name}");
        }
        // Another key, or another pairing, never verifies.
        let mut other = ch;
        other[31] ^= 1;
        assert!(
            verify_chain(&chain, &other, &kp, &[test_root]).is_err(),
            "{name}"
        );
    }
    let tee = cases.iter().find(|c| c["name"] == "tee_biometric").unwrap();
    let a: AppKeyAttestation = serde_json::from_value(tee["want"].clone()).unwrap();
    assert_eq!(a.security, KeySecurity::Tee);
    assert!(a.uv_bound());
}

/// The file is pure printable ASCII (plus layout newlines).
#[test]
fn app_key_attest_vector_file_is_ascii() {
    assert!(VECTOR
        .chars()
        .all(|c| c == '\n' || (' '..='~').contains(&c)));
}

/// The pins are the Google roots' keys: `google-attestation-roots.pem` is
/// <https://android.googleapis.com/attestation/root> as fetched 2026-12-03.
#[test]
fn google_roots_are_pinned() {
    use base64::Engine as _;
    let pem = include_str!("vectors/google-attestation-roots.pem");
    let mut pins = Vec::new();
    for block in pem.split("-----BEGIN CERTIFICATE-----").skip(1) {
        let body: String = block
            .split("-----END CERTIFICATE-----")
            .next()
            .unwrap()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(body)
            .unwrap();
        pins.push(saiife_wire::attest::spki_sha256(&der).unwrap());
    }
    assert_eq!(pins, GOOGLE_ROOTS.to_vec());
}

/// A real device chain (Google's own test data) parses and verifies up to
/// the pinned Google root; only its challenge (another app's) is refused,
/// so the DER reader, the RSA and ECDSA checks and the pins agree with a
/// real keystore's output.
#[test]
fn real_android_tee_chain_verifies_to_google_root() {
    let v: Value =
        serde_json::from_str(include_str!("vectors/android-sample-ec-tee.json")).unwrap();
    let chain: Vec<Vec<u8>> = v["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| b64::dec(x.as_str().unwrap()).unwrap())
        .collect();
    // The leaf's P-256 point follows its SPKI header.
    let hdr: &[u8] = &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    let at = chain[0]
        .windows(hdr.len())
        .position(|w| w == hdr)
        .expect("a P-256 leaf")
        + hdr.len();
    let kp: [u8; 65] = chain[0][at..at + 65].try_into().unwrap();
    let got = verify_chain(&chain, &[0u8; 32], &kp, &GOOGLE_ROOTS);
    assert_eq!(
        got,
        Err("the attestation challenge is not this pairing's".to_string())
    );
    // Without the pins it is not trusted at all.
    assert!(verify_chain(&chain, &[0u8; 32], &kp, &[[0u8; 32]]).is_err());
}
