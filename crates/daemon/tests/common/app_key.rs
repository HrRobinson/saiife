//! The phone app's touch key in tests (CLI-T1, CLI-T2): the `AppKey` a pair
//! request carries, and the assertion the app makes over a challenge.
//! Included by path (`#[path = "common/app_key.rs"] mod app_key;`) from the
//! test binaries that pair or touch with the app key.

use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use saiife_wire::attest::testing as attest;
use saiife_wire::sig::TestDevice;
use saiife_wire::{b64, pair};
use serde_json::{json, Value};

/// The phone app's touch key for this pairing: a fresh P-256 key, its
/// `AppKey` (device key signs raw, touch key signs DER over the pop domain),
/// its 65-byte public key, and the key pair itself (to sign assertions).
pub fn app_key_for(pair_id: &str, d: &TestDevice) -> (pair::AppKey, [u8; 65], EcdsaKeyPair) {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let (key, touch_pub) = app_key_with(pair_id, d, &kp);
    (key, touch_pub, kp)
}

/// The `AppKey` of an existing touch key `kp` for this pairing, and its
/// 65-byte public key.
pub fn app_key_with(pair_id: &str, d: &TestDevice, kp: &EcdsaKeyPair) -> (pair::AppKey, [u8; 65]) {
    let rng = ring::rand::SystemRandom::new();
    let mut touch_pub = [0u8; 65];
    touch_pub.copy_from_slice(kp.public_key().as_ref());
    let msg = pair::key_binding_msg(pair_id, &d.public_raw(), &touch_pub);
    let pop = kp
        .sign(&rng, &[pair::APP_KEY_POP_DOMAIN, msg.as_slice()].concat())
        .unwrap();
    let ch = saiife_wire::attest::attestation_challenge(pair_id, &d.public_raw());
    let key = pair::AppKey {
        public_key: b64::enc(&touch_pub),
        credential_id: b64::enc(&saiife_touch::app_credential_id(&touch_pub)),
        pop_sig: b64::enc(pop.as_ref()),
        device_sig: b64::enc(&d.sign_domain(pair::APP_KEY_SIG_DOMAIN, &msg)),
        // A TEE key that needs the biometric per use, under the test root
        // the `test-attest` build trusts (M3).
        attestation: attest::chain_b64(&touch_pub, &attest::Opts::good(&ch)),
        apple_attest: None,
    };
    (key, touch_pub)
}

/// The `TouchProof` the app sends for challenge `ch` as touch request `rid`,
/// made for `origin` (the app's own is `saiife-app:<its device id>`), as
/// the app builds it: authData = SHA-256("app.saiife.local") ‖ UP|UV ‖ a
/// zero counter; clientDataJSON compact in the app's key order; a DER
/// signature over authData ‖ SHA-256(clientDataJSON).
pub fn app_proof(kp: &EcdsaKeyPair, origin: &str, rid: &str, ch: &[u8; 32]) -> Value {
    app_proof_flags(kp, origin, rid, ch, 0x05)
}

/// [`app_proof`] with authData flags `flags` (UP is 0x01, UV 0x04).
pub fn app_proof_flags(
    kp: &EcdsaKeyPair,
    origin: &str,
    rid: &str,
    ch: &[u8; 32],
    flags: u8,
) -> Value {
    let sha = |b: &[u8]| ring::digest::digest(&ring::digest::SHA256, b);
    let mut auth = sha(saiife_touch::APP_RP_ID.as_bytes()).as_ref().to_vec();
    auth.push(flags);
    auth.extend_from_slice(&0u32.to_be_bytes());
    let cdj = format!(
        "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"{origin}\"}}",
        b64::enc(ch)
    );
    let msg = [auth.as_slice(), sha(cdj.as_bytes()).as_ref()].concat();
    let rng = ring::rand::SystemRandom::new();
    let sig = kp.sign(&rng, &msg).unwrap();
    let mut touch_pub = [0u8; 65];
    touch_pub.copy_from_slice(kp.public_key().as_ref());
    json!({
        "request_id": rid,
        "credential_id": b64::enc(&saiife_touch::app_credential_id(&touch_pub)),
        "authenticator_data": b64::enc(&auth),
        "client_data_json": b64::enc(cdj.as_bytes()),
        "signature": b64::enc(sig.as_ref()),
    })
}
