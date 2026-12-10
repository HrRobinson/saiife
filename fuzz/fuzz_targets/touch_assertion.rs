#![no_main]
use std::collections::BTreeMap;
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use saiife_touch::authdata::{self, AT, UP};
use saiife_touch::{
    credential_from_attestation, verify, verify_parts, ActionRecord, Assertion, CoseKey,
    Credential, TouchClass, TouchError,
};

// Byte 0 selects the mode (mod 3); the rest is the input:
// 0: an `Assertion` as JSON, checked against the W3C L3 ES256 vector
//    (`verify_parts` for a webauthn and a fido2 credential, then `verify`);
// 1: raw authenticator data (`authdata::parse`, `credential_from_attestation`);
// 2: one COSE key (`CoseKey::parse`, `to_cose` round trip).

const VECTOR: &str = include_str!("../../crates/touch/tests/vectors/webauthn-l3-es256.json");
/// A fixed clock: `verify` reads no time of its own.
const NOW: u64 = 1_800_000_000;
const CREATED: &str = "2026-01-01T00:00:00.000Z";
/// SHA-256 of the vector's clientDataJSON (what a CTAP2 client sends as
/// `client_data_hash` when the "challenge" is that JSON).
const CDJ_SHA256: &str = "676a6e380fd31ea5710705c7be1ac4889b037895d0a25291f51251b7d7b1df02";

/// `(rp id, SHA-256 of it)`.
const RP_HASHES: [(&str, &str); 2] = [
    (
        "example.org",
        "bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b5",
    ),
    (
        "saiife.local",
        "5522cbda3a43251884429f2e86c08caa586a744541b9ecc0791d2b74c35afda6",
    ),
];

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Vector {
    rp_id: String,
    origin: String,
    challenge: Vec<u8>,
    id: Vec<u8>,
    auth_data: Vec<u8>,
    client_data_json: Vec<u8>,
    cdj_hash: [u8; 32],
    /// kind "webauthn", the vector's origin.
    web: Credential,
    /// The same key and id as kind "fido2".
    fido: Credential,
    record: ActionRecord,
}

static V: LazyLock<Vector> = LazyLock::new(|| {
    let v: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
    let field = |k: &str| v[k].as_str().unwrap().to_string();
    let reg = unhex(&field("registration_auth_data"));
    let att = authdata::parse(&reg).unwrap().attested.unwrap();
    let web = Credential {
        id: att.credential_id.clone(),
        public_key: att.public_key,
        kind: "webauthn".into(),
        rp_id: field("rp_id"),
        origins: vec![field("origin")],
        label: "w3c".into(),
        owner_uid: 1000,
        owner_sid: None,
        sign_count: 0,
        created: CREATED.into(),
        aaguid: "8446ccb9ab1db374750b2367ff6f3a1f".into(),
        app_attest: None,
    };
    let fido = Credential {
        kind: "fido2".into(),
        origins: Vec::new(),
        ..web.clone()
    };
    let record = ActionRecord {
        instance_id: [7; 16],
        request_id: 1,
        class: TouchClass::Land,
        summary: "land".into(),
        fields: BTreeMap::new(),
        nonce: [9; 32],
        expires_at: NOW + 300,
    };
    Vector {
        rp_id: field("rp_id"),
        origin: field("origin"),
        challenge: unhex(&field("challenge")),
        id: att.credential_id,
        auth_data: unhex(&field("authenticator_data")),
        client_data_json: unhex(&field("client_data_json")),
        cdj_hash: unhex(CDJ_SHA256).try_into().unwrap(),
        web,
        fido,
        record,
    }
});

fn over_caps(asr: &Assertion) -> bool {
    let cdj = match asr {
        Assertion::WebAuthn {
            client_data_json, ..
        } => client_data_json.len() > 2048,
        Assertion::Ctap2 { .. } => false,
    };
    cdj || asr.credential_id().len() > 1023
        || asr.auth_data().len() > 1024
        || asr.signature().len() > 256
}

fn assertion(data: &[u8]) {
    let v = &*V;
    let Ok(asr) = serde_json::from_slice::<Assertion>(data) else {
        return;
    };
    // The JSON form round-trips (base64url and hex are canonical).
    let again: Assertion = serde_json::from_slice(&serde_json::to_vec(&asr).unwrap()).unwrap();
    assert_eq!(again, asr);

    let web = verify_parts(&v.web, &asr, &v.rp_id, &v.challenge, false);
    let fido = verify_parts(&v.fido, &asr, &v.rp_id, &v.client_data_json, false);
    if over_caps(&asr) {
        assert_eq!(web, Err(TouchError::Malformed));
        assert_eq!(fido, Err(TouchError::Malformed));
    }
    // Only the vector's signed bytes verify. The signature itself is not
    // compared: ECDSA (r, n-s) is also valid and ring accepts it.
    if let Ok(r) = web {
        assert_eq!(r, (0x19, 0));
        match &asr {
            Assertion::WebAuthn {
                credential_id,
                auth_data,
                client_data_json,
                origin,
                ..
            } => {
                assert_eq!(credential_id, &v.id);
                assert_eq!(auth_data, &v.auth_data);
                assert_eq!(client_data_json, &v.client_data_json);
                assert_eq!(origin, &v.origin);
            }
            Assertion::Ctap2 { .. } => panic!("a webauthn credential accepted a fido2 assertion"),
        }
    }
    if let Ok(r) = fido {
        assert_eq!(r, (0x19, 0));
        match &asr {
            Assertion::Ctap2 {
                credential_id,
                auth_data,
                client_data_hash,
                ..
            } => {
                assert_eq!(credential_id, &v.id);
                assert_eq!(auth_data, &v.auth_data);
                assert_eq!(client_data_hash, &v.cdj_hash);
            }
            Assertion::WebAuthn { .. } => {
                panic!("a fido2 credential accepted a webauthn assertion")
            }
        }
    }
    // The vector has UV unset: a caller that needs UV never accepts.
    assert!(verify_parts(&v.web, &asr, &v.rp_id, &v.challenge, true).is_err());
    assert!(verify_parts(&v.fido, &asr, &v.rp_id, &v.client_data_json, true).is_err());
    // The wrong rp id never verifies.
    assert!(verify_parts(&v.web, &asr, "saiife.local", &v.challenge, false).is_err());

    // Through `verify`: the action-bound challenge was never signed by the
    // vector's key, so nothing verifies, before or after expiry.
    let creds = [v.web.clone(), v.fido.clone()];
    assert!(verify(&creds, &v.record, &asr, &v.rp_id, NOW).is_err());
    assert!(verify(&creds, &v.record, &asr, &v.rp_id, NOW + 301).is_err());
}

fn auth_data(raw: &[u8]) {
    let parsed = authdata::parse(raw);
    if let Ok(ad) = &parsed {
        assert!(raw.len() >= 37);
        assert_eq!(&ad.rp_id_hash[..], &raw[..32]);
        assert_eq!(ad.flags, raw[32]);
        assert_eq!(
            ad.sign_count,
            u32::from_be_bytes([raw[33], raw[34], raw[35], raw[36]])
        );
        assert_eq!(ad.attested.is_some(), ad.flags & AT != 0);
        if let Some(att) = &ad.attested {
            assert!((1..=1023).contains(&att.credential_id.len()));
            let cose = att.public_key.to_cose();
            assert_eq!(
                CoseKey::parse(&cose),
                Ok((att.public_key.clone(), cose.len()))
            );
        }
    }
    for (rp, rp_hash) in RP_HASHES {
        let c = credential_from_attestation(raw, rp, "key", 1000, None, CREATED);
        let ad = match &parsed {
            Ok(ad) => ad,
            Err(e) => {
                assert_eq!(c, Err(*e));
                continue;
            }
        };
        // Needs AT, UP and the rp id hash; nothing else is checked.
        let want = ad.attested.is_some() && ad.flags & UP != 0 && hex(&ad.rp_id_hash) == rp_hash;
        assert_eq!(c.is_ok(), want);
        if let (Ok(c), Some(att)) = (c, &ad.attested) {
            assert_eq!(c.id, att.credential_id);
            assert_eq!(c.public_key, att.public_key);
            assert_eq!(c.sign_count, ad.sign_count);
            assert_eq!((c.kind.as_str(), c.rp_id.as_str()), ("fido2", rp));
            assert_eq!(c.aaguid, hex(&att.aaguid));
        }
    }
}

fn cose(raw: &[u8]) {
    let Ok((k, n)) = CoseKey::parse(raw) else {
        return;
    };
    assert!(n >= 1 && n <= raw.len());
    // Only the first n bytes were read.
    assert_eq!(CoseKey::parse(&raw[..n]), Ok((k.clone(), n)));
    let enc = k.to_cose();
    assert_eq!(CoseKey::parse(&enc), Ok((k.clone(), enc.len())));
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => assertion(rest),
        1 => auth_data(rest),
        _ => cose(rest),
    }
});
