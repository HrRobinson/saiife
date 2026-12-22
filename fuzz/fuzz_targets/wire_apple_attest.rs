#![no_main]
use libfuzzer_sys::fuzz_target;
use saiife_wire::apple_attest::{
    app_id_hash, verify_apple_attest, AppleTrust, APPLE_ROOT_DER, APPLE_ROOT_PIN,
};

// The input is an App Attest attestation object, checked as the machine
// checks an iPhone's at pairing: against the pinned Apple root and the App
// ID of Apple's published sample (seeded in the corpus), at its date. It
// must never panic, and anything it accepts is a Secure Enclave key whose
// key id is in the object (the authData credentialId).

const SAMPLE_KEY_ID: [u8; 32] = [
    0xce, 0x04, 0x98, 0xf5, 0x84, 0x83, 0xfb, 0xb4, 0xda, 0x0d, 0x7b, 0x2c, 0x63, 0xa5, 0xa5, 0x38,
    0xf5, 0x52, 0xd4, 0xad, 0xcb, 0x9a, 0x4f, 0xa9, 0x16, 0x19, 0x5c, 0x49, 0x61, 0x3e, 0x65, 0x5d,
];

fn run(data: &[u8]) {
    let trust = AppleTrust {
        anchors: vec![APPLE_ROOT_DER.to_vec()],
        pins: vec![APPLE_ROOT_PIN],
        app_ids: vec![app_id_hash("1234567890.com.example.myapp")],
        allow_develop: false,
        now: 1_776_800_000,
    };
    if let Ok(v) = verify_apple_attest(&SAMPLE_KEY_ID, data, b"example_server_challenge", &trust) {
        assert!(v.attestation.uv_bound());
        assert!(!v.develop);
    }
    // The same bytes as a key id never panic either.
    let _ = verify_apple_attest(data, data, data, &trust);
}

fuzz_target!(|data: &[u8]| run(data));
