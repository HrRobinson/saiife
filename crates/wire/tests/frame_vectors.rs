//! The frozen vectors (frame, pair, machine hello), and the hub claim vector (`hub-claim-v1.json`, added later). Plan 30's `node --test` checks the first three.

use saiife_wire::b64;
use saiife_wire::frame::parse_body;
use saiife_wire::sig::{device_id_of, machine_id_of, verify_p256};

fn s(v: &serde_json::Value, k: &str) -> String {
    v[k].as_str().unwrap().to_string()
}

#[test]
fn frozen_vector_verifies() {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/frame-v1.json")).unwrap();
    let pk = b64::dec_n::<65>(&s(&v, "public_raw_b64u")).unwrap();
    let body = s(&v, "body");
    let sig = b64::dec_n::<64>(&s(&v, "sig_b64u")).unwrap();
    let bad = b64::dec_n::<64>(&s(&v, "bad_sig_b64u")).unwrap();
    assert!(verify_p256(&pk, body.as_bytes(), &sig));
    assert!(!verify_p256(&pk, body.as_bytes(), &bad));
    let f = parse_body(body.as_bytes()).unwrap();
    assert_eq!(f.device_id, s(&v, "device_id"));
    assert_eq!(device_id_of(&pk), s(&v, "device_id"));
    assert_eq!(machine_id_of(&pk), s(&v, "machine_id"));
}

#[test]
fn frozen_pair_vector() {
    use saiife_wire::pair::{proof, short_code};
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/pair-v1.json")).unwrap();
    let secret = b64::dec_n::<32>(&s(&v, "secret_b64u")).unwrap();
    assert_eq!(secret, std::array::from_fn::<u8, 32, _>(|i| i as u8));
    let m = b64::dec_n::<65>(&s(&v, "machine_pub_b64u")).unwrap();
    let d = b64::dec_n::<65>(&s(&v, "device_pub_b64u")).unwrap();
    let id = s(&v, "pair_id");
    assert_eq!(b64::enc(&proof(&secret, &id, &d)), s(&v, "proof_b64u"));
    assert_eq!(short_code(&m, &d, &secret), s(&v, "short_code"));
}

/// The passkey create challenge (plan 31), pinned in the pair vector file as
/// an extra key: the existing keys are untouched.
#[test]
fn passkey_challenge_vector() {
    use saiife_wire::pair::{passkey_challenge, PASSKEY_CHALLENGE_DOMAIN, PASSKEY_DOMAIN};
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/pair-v1.json")).unwrap();
    let d = b64::dec_n::<65>(&s(&v, "device_pub_b64u")).unwrap();
    let c = passkey_challenge(&s(&v, "pair_id"), &d);
    assert_eq!(b64::hex(&c), s(&v, "passkey_challenge_hex"));
    assert_eq!(PASSKEY_CHALLENGE_DOMAIN, b"saiife-pair-passkey-v1\n");
    assert_eq!(PASSKEY_DOMAIN, b"saiife-pair-passkey-v1 sig\n");
}

/// The frozen machine-hello vector (plan 29): the bytes the machine key
/// signs for a seal handshake (both bindings) and for the hub hello. The
/// stored signatures were made once by a throwaway key; ECDSA signatures are
/// randomized, so they are verified, never regenerated and compared.
#[test]
fn frozen_machine_hello_vector() {
    use saiife_wire::seal::{
        hub_hello_msg, machine_hello_msg, SealBinding, HUB_HELLO_DOMAIN, MACHINE_HELLO_DOMAIN,
    };
    use saiife_wire::sig::verify_p256_domain;
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/machine-hello-v1.json")).unwrap();
    assert_eq!(
        s(&v, "machine_hello_domain").as_bytes(),
        MACHINE_HELLO_DOMAIN
    );
    assert_eq!(s(&v, "hub_hello_domain").as_bytes(), HUB_HELLO_DOMAIN);
    let pk = b64::dec_n::<65>(&s(&v, "machine_pub_b64u")).unwrap();
    assert_eq!(machine_id_of(&pk), s(&v, "machine_id"));
    let sid = b64::dec_n::<16>(&s(&v, "session_id_b64u")).unwrap();
    let eph = b64::dec_n::<65>(&s(&v, "machine_eph_b64u")).unwrap();
    let sig = |k: &str| b64::dec_n::<64>(&s(&v, k)).unwrap();
    for (b, hex_key, sig_key) in [
        (
            SealBinding::Device(s(&v, "device_id")),
            "machine_hello_device_hex",
            "machine_hello_device_sig_b64u",
        ),
        (
            SealBinding::Pair(s(&v, "pair_id")),
            "machine_hello_pair_hex",
            "machine_hello_pair_sig_b64u",
        ),
    ] {
        let msg = machine_hello_msg(&sid, &eph, &b);
        assert_eq!(b64::hex(&msg), s(&v, hex_key), "{b:?}");
        assert!(verify_p256_domain(
            &pk,
            MACHINE_HELLO_DOMAIN,
            &msg,
            &sig(sig_key)
        ));
        assert!(!verify_p256_domain(
            &pk,
            HUB_HELLO_DOMAIN,
            &msg,
            &sig(sig_key)
        ));
    }
    // A device signature does not open a pairing session, nor the reverse.
    let pair_msg = machine_hello_msg(&sid, &eph, &SealBinding::Pair(s(&v, "pair_id")));
    assert!(!verify_p256_domain(
        &pk,
        MACHINE_HELLO_DOMAIN,
        &pair_msg,
        &sig("machine_hello_device_sig_b64u")
    ));
    let nonce = b64::dec(&s(&v, "hub_nonce_b64u")).unwrap();
    let hh = hub_hello_msg(&nonce, &s(&v, "machine_id"));
    assert_eq!(b64::hex(&hh), s(&v, "hub_hello_hex"));
    assert!(verify_p256_domain(
        &pk,
        HUB_HELLO_DOMAIN,
        &hh,
        &sig("hub_hello_sig_b64u")
    ));
    assert!(!verify_p256_domain(
        &pk,
        MACHINE_HELLO_DOMAIN,
        &hh,
        &sig("hub_hello_sig_b64u")
    ));
}

/// The hub claim and release statements (link protocol v1, additive): the
/// exact bytes the machine key signs, pinned in the new vector file
/// `hub-claim-v1.json` (a copy is in saiife-hub
/// `backend/tests/relay/vectors`, checked by `test_wirecrypto.py`). The
/// inputs reuse the frozen machine-hello vector's machine id and device id;
/// the frozen vector files are not touched. Signatures are randomized, so a
/// fresh key signs and verifies here, and the domains must not cross.
#[test]
fn hub_claim_and_release_messages() {
    use saiife_wire::seal::{
        hub_claim_msg, hub_hello_msg, hub_release_msg, HUB_CLAIM_DOMAIN, HUB_HELLO_DOMAIN,
        HUB_RELEASE_DOMAIN, MACHINE_HELLO_DOMAIN,
    };
    use saiife_wire::sig::{verify_p256_domain, MachineKey};
    let v: serde_json::Value =
        serde_json::from_str(include_str!("vectors/hub-claim-v1.json")).unwrap();
    assert_eq!(HUB_CLAIM_DOMAIN, s(&v, "hub_claim_domain").as_bytes());
    assert_eq!(HUB_RELEASE_DOMAIN, s(&v, "hub_release_domain").as_bytes());
    assert_eq!(HUB_CLAIM_DOMAIN, b"saiife-hub-claim-v1\n");
    assert_eq!(HUB_RELEASE_DOMAIN, b"saiife-hub-release-v1\n");
    let nonce = b64::dec(&s(&v, "hub_nonce_b64u")).unwrap();
    assert_eq!(nonce, (32u8..64).collect::<Vec<u8>>());
    let mid = s(&v, "machine_id");
    let frozen: serde_json::Value =
        serde_json::from_str(include_str!("vectors/machine-hello-v1.json")).unwrap();
    assert_eq!(mid, s(&frozen, "machine_id"));
    assert_eq!(s(&v, "device_id"), s(&frozen, "device_id"));
    let mid = mid.as_str();
    let claim = hub_claim_msg(
        &nonce,
        mid,
        &s(&v, "pair_session"),
        &s(&v, "pair_id"),
        &s(&v, "device_id"),
    )
    .unwrap();
    assert_eq!(b64::hex(&claim), s(&v, "hub_claim_hex"));
    let release = hub_release_msg(&nonce, mid);
    assert_eq!(b64::hex(&release), s(&v, "hub_release_hex"));
    // The release has the hub hello's shape: only the domain tells them apart.
    assert_eq!(release, hub_hello_msg(&nonce, mid));
    let rng = ring::rand::SystemRandom::new();
    let (key, _) = MachineKey::generate(&rng).unwrap();
    let pk = key.public_raw();
    let sig = key.sign(HUB_CLAIM_DOMAIN, &claim, &rng);
    assert!(verify_p256_domain(&pk, HUB_CLAIM_DOMAIN, &claim, &sig));
    for other in [
        HUB_RELEASE_DOMAIN,
        HUB_HELLO_DOMAIN,
        MACHINE_HELLO_DOMAIN,
        saiife_wire::events::EVENTS_DOMAIN_V2,
    ] {
        assert!(!verify_p256_domain(&pk, other, &claim, &sig));
    }
    let sig = key.sign(HUB_RELEASE_DOMAIN, &release, &rng);
    assert!(verify_p256_domain(&pk, HUB_RELEASE_DOMAIN, &release, &sig));
    assert!(!verify_p256_domain(&pk, HUB_HELLO_DOMAIN, &release, &sig));
    // Every variable field is length-prefixed, so none can shift into another.
    let a = hub_claim_msg(&nonce, mid, "AB", "C", "d-5302211822a7695d").unwrap();
    let b = hub_claim_msg(&nonce, mid, "A", "BC", "d-5302211822a7695d").unwrap();
    assert_ne!(a, b);
    // Fields that do not fit their one-byte length, or are not ASCII ids, are refused.
    assert!(hub_claim_msg(&[0; 256], mid, "S", "P", "d-5302211822a7695d").is_err());
    assert!(hub_claim_msg(&nonce, mid, &"s".repeat(256), "P", "d-5302211822a7695d").is_err());
    assert!(hub_claim_msg(&nonce, mid, "S", "", "d-5302211822a7695d").is_err());
    assert!(hub_claim_msg(&nonce, "short", "S", "P", "d-5302211822a7695d").is_err());
    assert!(hub_claim_msg(&nonce, mid, "S", "P", "d-nothex").is_err());
}
